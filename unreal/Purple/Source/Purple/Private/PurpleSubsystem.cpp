#include "PurpleSubsystem.h"

#include "Async/Async.h"
#include "Engine/GameInstance.h"
#include "GeneralProjectSettings.h"
#include "HAL/CriticalSection.h"
#include "Misc/Paths.h"
#include "Misc/ScopeLock.h"
#include "purple.h"

#include <stdlib.h>

DEFINE_LOG_CATEGORY_STATIC(LogPurple, Log, All);

static_assert(static_cast<int>(EPurpleReason::Ok) == PURPLE_OK && static_cast<int>(EPurpleReason::VmLimit) == PURPLE_VM_LIMIT,
	"EPurpleReason must follow purple_reason");

/** The C library's handle, shared with background tasks so it outlives the subsystem while a call is running. */
class FPurpleHandle
{
public:
	FPurpleHandle(purple_t* InP, purple_t* InR) : P(InP), R(InR) {}
	~FPurpleHandle() { purple_free(P); purple_free(R); }
	purple_t* P;
	purple_t* R;
	FCriticalSection ReadLock;
	/** A purple_t isn't thread-safe: one call at a time. */
	FCriticalSection Lock;
};

static FString Str(const char* S) { return UTF8_TO_TCHAR(S ? S : ""); }

template <typename FWork>
static auto Quick(FPurpleHandle& H, FWork Work)
{
	if (H.Lock.TryLock())
	{
		auto Result = Work(H.P);
		H.Lock.Unlock();
		return Result;
	}
	FScopeLock L(&H.ReadLock);
	return Work(H.R);
}

static FPurpleState ToState(const purple_state& S)
{
	FPurpleState R;
	R.bValid = S.valid != 0;
	R.Reason = static_cast<EPurpleReason>(S.reason);
	R.ReasonName = Str(purple_reason_name(S.reason));
	R.Message = Str(S.message);
	R.bOffline = S.offline != 0;
	R.LicenseKey = Str(S.license_key);
	R.RegistrationUrl = Str(S.registration_url);
	R.ErrorCode = Str(S.error_code);
	R.Tier = Str(S.tier);
	R.Status = Str(S.status);
	R.ExpiresAt = Str(S.expires_at);
	R.ValidUntil = Str(S.valid_until);
	R.bTrial = S.trial != 0;
	R.bFloating = S.floating != 0;
	R.LaunchesLeft = static_cast<int32>(S.launches_left);
	R.HeartbeatSeconds = static_cast<int32>(S.heartbeat_seconds);
	R.bTestMode = S.test_mode != 0;
	R.LicenseJson = Str(S.license_json);
	TArray<char> List;
	List.SetNumZeroed(8192);
	if (purple_features(&S, List.GetData(), List.Num()) > 0)
	{
		Str(List.GetData()).ParseIntoArray(R.Features, TEXT("\n"), true);
	}
	return R;
}

static FPurpleUpdate ToUpdate(const purple_update& U)
{
	FPurpleUpdate R;
	R.bAvailable = U.available != 0;
	R.bBetaAllowed = U.beta_allowed != 0;
	R.Channel = Str(U.channel);
	R.Version = Str(U.version);
	R.Build = Str(U.build);
	R.ReleasedAt = Str(U.released_at);
	R.Install = Str(U.install);
	R.bCritical = U.critical != 0;
	R.PageUrl = Str(U.page_url);
	R.Url = Str(U.url);
	R.Filename = Str(U.filename);
	R.Size = static_cast<int64>(U.size);
	R.Sha256 = Str(U.sha256);
	R.BlockedVersion = Str(U.blocked_version);
	R.BlockedMessage = Str(U.blocked_message);
	R.Error = Str(U.error);
	R.Notes = Str(U.notes);
	R.NotesHtml = Str(U.notes_html);
	return R;
}

bool UPurpleSubsystem::Configure(const FString& ProductId, const TArray<FString>& PublicKeys, const FString& AppVersion, const FString& ApiBase, const FString& Proxy, bool bAntiDebug)
{
	// UTF-8 copies that live until purple_new has copied them.
	const FTCHARToUTF8 Product(*ProductId), Version(*AppVersion), Api(*ApiBase), ProxyU(*Proxy);
	const UGeneralProjectSettings* Project = GetDefault<UGeneralProjectSettings>();
	const FTCHARToUTF8 Vendor(*Project->CompanyName), AppName(*Project->ProjectName);
	const FString StorePath = FPaths::Combine(FPaths::ProjectSavedDir(), TEXT("purple-license.json"));
	const FTCHARToUTF8 Store(*StorePath);
	TArray<TArray<char>> KeyBytes;
	KeyBytes.Reserve(PublicKeys.Num());
	for (const FString& K : PublicKeys)
	{
		const FTCHARToUTF8 U(*K);
		TArray<char>& B = KeyBytes.AddDefaulted_GetRef();
		B.Append(reinterpret_cast<const char*>(U.Get()), U.Length());
		B.Add('\0');
	}
	TArray<const char*> Keys;
	for (const TArray<char>& B : KeyBytes) Keys.Add(B.GetData());

	purple_config C;
	FMemory::Memzero(C);
	C.product_id = reinterpret_cast<const char*>(Product.Get());
	C.public_keys = Keys.GetData();
	C.public_key_count = Keys.Num();
	C.app_version = reinterpret_cast<const char*>(Version.Get());
	C.api_base = ApiBase.IsEmpty() ? nullptr : reinterpret_cast<const char*>(Api.Get());
	C.store_path = reinterpret_cast<const char*>(Store.Get());
	C.vendor = Project->CompanyName.IsEmpty() ? nullptr : reinterpret_cast<const char*>(Vendor.Get());
	C.app_name = Project->ProjectName.IsEmpty() ? nullptr : reinterpret_cast<const char*>(AppName.Get());
	C.proxy = Proxy.IsEmpty() ? nullptr : reinterpret_cast<const char*>(ProxyU.Get());
	C.anti_debug = bAntiDebug ? 1 : 0;
	char Err[256] = {0};
	purple_t* P = purple_new(&C, Err, sizeof Err);
	purple_t* R = P ? purple_new(&C, Err, sizeof Err) : nullptr;
	if (!P || !R)
	{
		purple_free(P);
		UE_LOG(LogPurple, Error, TEXT("%s"), *Str(Err));
		Handle.Reset();
		return false;
	}
	Handle = MakeShared<FPurpleHandle, ESPMode::ThreadSafe>(P, R);
	return true;
}

bool UPurpleSubsystem::IsConfigured() const { return Handle.IsValid(); }

FString UPurpleSubsystem::ManagedKey() const
{
	if (!Handle) return FString();
	return Quick(*Handle, [](purple_t* P)
	{
		char Key[256] = {0};
		return purple_managed_key(P, Key, sizeof Key) ? Str(Key) : FString();
	});
}

FString UPurpleSubsystem::ProtectedValue(const FString& Name) const
{
	if (!Handle) return FString();
	const FTCHARToUTF8 Key(*Name);
	return Quick(*Handle, [&Key](purple_t* P)
	{
		TArray<char> Out;
		Out.SetNumZeroed(64 * 1024 + 1);
		const long N = purple_protected_value(P, reinterpret_cast<const char*>(Key.Get()), Out.GetData(), Out.Num());
		return N > 0 ? Str(Out.GetData()) : FString();
	});
}

static FPurpleUsage ToUsage(const purple_usage& U)
{
	FPurpleUsage R;
	R.bOk = U.ok != 0;
	R.Limit = U.limit;
	R.Used = U.used;
	R.Left = U.left;
	R.Period = Str(U.period);
	R.ResetsAt = Str(U.resets_at);
	R.ErrorCode = Str(U.error_code);
	R.Message = Str(U.message);
	return R;
}

FPurpleUsage UPurpleSubsystem::Usage()
{
	if (!Handle) return FPurpleUsage();
	return Quick(*Handle, [](purple_t* P)
	{
		const purple_state S = purple_status(P);
		return ToUsage(purple_usage_of(&S));
	});
}

FPurpleBundle UPurpleSubsystem::Bundle()
{
	if (!Handle) return FPurpleBundle();
	return Quick(*Handle, [](purple_t* P)
	{
		const purple_state S = purple_status(P);
		const purple_bundle B = purple_bundle_of(&S);
		FPurpleBundle R;
		R.bFound = B.found != 0;
		R.Id = Str(B.id);
		R.Name = Str(B.name);
		R.TierId = Str(B.tier_id);
		R.Tier = Str(B.tier);
		return R;
	});
}

void UPurpleSubsystem::RecordUsage(int32 Amount, FOnPurpleUsage Done)
{
	if (!Handle)
	{
		FPurpleUsage U;
		U.ErrorCode = TEXT("not_activated");
		U.Message = NotConfigured().Message;
		Done.ExecuteIfBound(U);
		return;
	}
	TSharedPtr<FPurpleHandle, ESPMode::ThreadSafe> H = Handle;
	Async(EAsyncExecution::ThreadPool, [H, Amount, Done = MoveTemp(Done)]() mutable
	{
		FPurpleUsage U;
		{
			FScopeLock L(&H->Lock);
			U = ToUsage(purple_record_usage(H->P, Amount));
		}
		AsyncTask(ENamedThreads::GameThread, [U, Done = MoveTemp(Done)]() { Done.ExecuteIfBound(U); });
	});
}

bool UPurpleSubsystem::HasFeature(const FPurpleState& State, const FString& Code)
{
	return State.bValid && State.Features.Contains(Code);
}

bool UPurpleSubsystem::Verify(const FString& Feature)
{
	if (!Handle) return false;
	const FTCHARToUTF8 U(*Feature);
	const char* F = Feature.IsEmpty() ? nullptr : reinterpret_cast<const char*>(U.Get());
	return Quick(*Handle, [F](purple_t* P) { return purple_verify(P, F) == 1; });
}

bool UPurpleSubsystem::Checkpoint(const FString& Name, const FString& Feature)
{
	if (!Handle || Name.IsEmpty()) return false;
	const FTCHARToUTF8 N(*Name);
	const FTCHARToUTF8 U(*Feature);
	const char* NamePtr = reinterpret_cast<const char*>(N.Get());
	const char* F = Feature.IsEmpty() ? nullptr : reinterpret_cast<const char*>(U.Get());
	return Quick(*Handle, [NamePtr, F](purple_t* P) { return purple_checkpoint(P, NamePtr, F) == 1; });
}

bool UPurpleSubsystem::DebuggerAttached()
{
	return purple_debugger_attached() == 1;
}

void UPurpleSubsystem::CheckFeature(const FString& Code, FOnPurpleDone Done)
{
	const FString C = Code;
	RunDone([C](FPurpleHandle& H, FString& Message)
	{
		const FTCHARToUTF8 U(*C);
		const bool bOk = purple_check_feature(H.P, reinterpret_cast<const char*>(U.Get())) == 1;
		if (!bOk) Message = TEXT("This copy can't use that feature.");
		return bOk;
	}, MoveTemp(Done));
}

FString UPurpleSubsystem::DeviceId() const
{
	if (!Handle) return FString();
	return Quick(*Handle, [](purple_t* P) { return Str(purple_device_id(P)); });
}

FString UPurpleSubsystem::OfflineRequest() const
{
	if (!Handle) return FString();
	return Quick(*Handle, [](purple_t* P)
	{
		char* Request = purple_offline_request(P);
		const FString Text = Str(Request);
		free(Request);
		return Text;
	});
}

FPurpleState UPurpleSubsystem::ImportLicenseFile(const FString& Text)
{
	if (!Handle) return NotConfigured();
	FPurpleState S;
	{
		const FTCHARToUTF8 U(*Text);
		FScopeLock L(&Handle->Lock);
		S = ToState(purple_import_license_file(Handle->P, reinterpret_cast<const char*>(U.Get())));
	}
	Received(S);
	return S;
}

void UPurpleSubsystem::Forget()
{
	if (!Handle) return;
	{
		FScopeLock L(&Handle->Lock);
		purple_forget(Handle->P);
	}
	Status();
}

void UPurpleSubsystem::SetBeta(bool bOn)
{
	if (!Handle) return;
	FScopeLock L(&Handle->Lock);
	purple_set_beta(Handle->P, bOn ? 1 : 0);
}

bool UPurpleSubsystem::IsBeta() const
{
	if (!Handle) return false;
	return Quick(*Handle, [](purple_t* P) { return purple_beta(P) == 1; });
}

int32 UPurpleSubsystem::BetaAllowed() const
{
	if (!Handle) return -1;
	return Quick(*Handle, [](purple_t* P) { return static_cast<int32>(purple_beta_allowed(P)); });
}

void UPurpleSubsystem::CheckForUpdates(FOnPurpleUpdateChecked Done)
{
	if (!Handle)
	{
		FPurpleUpdate Update;
		Update.Error = NotConfigured().Message;
		Done.ExecuteIfBound(Update);
		return;
	}
	TSharedPtr<FPurpleHandle, ESPMode::ThreadSafe> H = Handle;
	Async(EAsyncExecution::ThreadPool, [H, Done = MoveTemp(Done)]() mutable
	{
		FPurpleUpdate Update;
		{
			FScopeLock L(&H->Lock);
			purple_update U = purple_check_for_updates(H->P, -1, nullptr, nullptr);
			Update = ToUpdate(U);
			purple_update_free(&U);
		}
		AsyncTask(ENamedThreads::GameThread, [Update, Done = MoveTemp(Done)]() { Done.ExecuteIfBound(Update); });
	});
}

FPurpleState UPurpleSubsystem::NotConfigured() const
{
	FPurpleState S;
	S.Reason = EPurpleReason::Server;
	S.ReasonName = TEXT("server");
	S.Message = TEXT("purple isn't configured. Call Configure first.");
	return S;
}

FPurpleState UPurpleSubsystem::Status()
{
	if (!Handle) return NotConfigured();
	const FPurpleState S = Quick(*Handle, [](purple_t* P) { return ToState(purple_status(P)); });
	Received(S);
	return S;
}

void UPurpleSubsystem::RunState(TFunction<FPurpleState(FPurpleHandle&)> Work, FOnPurpleChecked Done)
{
	if (!Handle)
	{
		Done.ExecuteIfBound(NotConfigured());
		return;
	}
	TSharedPtr<FPurpleHandle, ESPMode::ThreadSafe> H = Handle;
	TWeakObjectPtr<UPurpleSubsystem> Self(this);
	Async(EAsyncExecution::ThreadPool, [H, Self, Work = MoveTemp(Work), Done = MoveTemp(Done)]() mutable
	{
		FPurpleState S;
		{
			FScopeLock L(&H->Lock);
			S = Work(*H);
		}
		AsyncTask(ENamedThreads::GameThread, [Self, S, Done = MoveTemp(Done)]()
		{
			if (Self.IsValid()) Self->Received(S);
			Done.ExecuteIfBound(S);
		});
	});
}

void UPurpleSubsystem::RunDone(TFunction<bool(FPurpleHandle&, FString&)> Work, FOnPurpleDone Done)
{
	if (!Handle)
	{
		Done.ExecuteIfBound(false, NotConfigured().Message);
		return;
	}
	TSharedPtr<FPurpleHandle, ESPMode::ThreadSafe> H = Handle;
	Async(EAsyncExecution::ThreadPool, [H, Work = MoveTemp(Work), Done = MoveTemp(Done)]() mutable
	{
		FString Message;
		bool bOk;
		{
			FScopeLock L(&H->Lock);
			bOk = Work(*H, Message);
		}
		AsyncTask(ENamedThreads::GameThread, [bOk, Message, Done = MoveTemp(Done)]() { Done.ExecuteIfBound(bOk, Message); });
	});
}

void UPurpleSubsystem::Check(FOnPurpleChecked Done)
{
	RunState([](FPurpleHandle& H) { return ToState(purple_check(H.P)); }, MoveTemp(Done));
}

void UPurpleSubsystem::Activate(const FString& LicenseKey, FOnPurpleChecked Done)
{
	const FString Key = LicenseKey;
	RunState([Key](FPurpleHandle& H)
	{
		const FTCHARToUTF8 U(*Key);
		return ToState(purple_activate(H.P, reinterpret_cast<const char*>(U.Get())));
	}, MoveTemp(Done));
}

void UPurpleSubsystem::StartTrial(FOnPurpleChecked Done)
{
	RunState([](FPurpleHandle& H) { return ToState(purple_start_trial(H.P)); }, MoveTemp(Done));
}

void UPurpleSubsystem::Release(FOnPurpleDone Done)
{
	if (UGameInstance* GI = GetGameInstance()) GI->GetTimerManager().ClearTimer(Heartbeat);
	RunDone([](FPurpleHandle& H, FString& Message)
	{
		char Msg[512] = {0};
		const bool bOk = purple_release(H.P, Msg, sizeof Msg) == 1;
		Message = Str(Msg);
		return bOk;
	}, MoveTemp(Done));
}

void UPurpleSubsystem::Deactivate(FOnPurpleDone Done)
{
	if (UGameInstance* GI = GetGameInstance()) GI->GetTimerManager().ClearTimer(Heartbeat);
	RunDone([](FPurpleHandle& H, FString& Message)
	{
		char Msg[512] = {0};
		const bool bOk = purple_deactivate(H.P, Msg, sizeof Msg) == 1;
		Message = Str(Msg);
		return bOk;
	}, MoveTemp(Done));
}

void UPurpleSubsystem::Received(const FPurpleState& S)
{
	const bool bChanged = !bHaveState || LastState.bValid != S.bValid || LastState.Reason != S.Reason;
	LastState = S;
	bHaveState = true;
	if (bChanged) OnLicenseChanged.Broadcast(S);

	// Floating keys: keep checking in while the game runs. While every seat is taken, or purple can't be reached, try
	// again every minute.
	UGameInstance* GI = GetGameInstance();
	if (!GI) return;
	FTimerManager& Timers = GI->GetTimerManager();
	Timers.ClearTimer(Heartbeat);
	if (S.bFloating && !S.LicenseKey.IsEmpty() && (S.bValid || S.Reason == EPurpleReason::NoSeats || S.bOffline))
	{
		const int32 Every = S.bValid && !S.bOffline ? FMath::Max(60, S.HeartbeatSeconds) : 60;
		TWeakObjectPtr<UPurpleSubsystem> Self(this);
		Timers.SetTimer(Heartbeat, FTimerDelegate::CreateLambda([Self]()
		{
			if (Self.IsValid()) Self->Check(FOnPurpleChecked());
		}), static_cast<float>(Every), false);
	}
}

void UPurpleSubsystem::Deinitialize()
{
	if (UGameInstance* GI = GetGameInstance()) GI->GetTimerManager().ClearTimer(Heartbeat);
	// Floating keys: give the seat back as the game quits, so another computer can use it right away.
	if (Handle && LastState.bFloating && LastState.bValid)
	{
		Quick(*Handle, [](purple_t* P)
		{
			char Msg[256] = {0};
			return purple_release(P, Msg, sizeof Msg);
		});
	}
	Handle.Reset();
	Super::Deinitialize();
}
