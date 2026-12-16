#include "PurpleAsyncActions.h"

#include "Engine/Engine.h"
#include "Engine/GameInstance.h"
#include "Engine/World.h"
#include "PurpleSubsystem.h"

static UPurpleSubsystem* SubsystemFor(UObject* WorldContextObject)
{
	UWorld* World = GEngine ? GEngine->GetWorldFromContextObject(WorldContextObject, EGetWorldErrorMode::LogAndReturnNull) : nullptr;
	UGameInstance* GI = World ? World->GetGameInstance() : nullptr;
	return GI ? GI->GetSubsystem<UPurpleSubsystem>() : nullptr;
}

static UPurpleStateAction* MakeStateAction(UObject* WorldContextObject)
{
	UPurpleStateAction* A = NewObject<UPurpleStateAction>();
	A->RegisterWithGameInstance(WorldContextObject);
	return A;
}

UPurpleStateAction* UPurpleStateAction::CheckLicense(UObject* WorldContextObject)
{
	UPurpleStateAction* A = MakeStateAction(WorldContextObject);
	A->World = WorldContextObject;
	A->Kind = 0;
	return A;
}

UPurpleStateAction* UPurpleStateAction::ActivateLicense(UObject* WorldContextObject, const FString& LicenseKey)
{
	UPurpleStateAction* A = MakeStateAction(WorldContextObject);
	A->World = WorldContextObject;
	A->Kind = 1;
	A->Key = LicenseKey;
	return A;
}

UPurpleStateAction* UPurpleStateAction::StartTrial(UObject* WorldContextObject)
{
	UPurpleStateAction* A = MakeStateAction(WorldContextObject);
	A->World = WorldContextObject;
	A->Kind = 2;
	return A;
}

void UPurpleStateAction::Activate()
{
	UPurpleSubsystem* Purple = SubsystemFor(World.Get());
	TWeakObjectPtr<UPurpleStateAction> Self(this);
	FOnPurpleChecked Then = FOnPurpleChecked::CreateLambda([Self](const FPurpleState& S)
	{
		if (!Self.IsValid()) return;
		Self->Done.Broadcast(S);
		Self->SetReadyToDestroy();
	});
	if (!Purple)
	{
		FPurpleState S;
		S.Reason = EPurpleReason::Server;
		S.ReasonName = TEXT("server");
		S.Message = TEXT("purple isn't available here: there's no game instance.");
		Then.Execute(S);
		return;
	}
	switch (Kind)
	{
	case 1: Purple->Activate(Key, MoveTemp(Then)); break;
	case 2: Purple->StartTrial(MoveTemp(Then)); break;
	default: Purple->Check(MoveTemp(Then)); break;
	}
}

UPurpleDoneAction* UPurpleDoneAction::ReleaseSeat(UObject* WorldContextObject)
{
	UPurpleDoneAction* A = NewObject<UPurpleDoneAction>();
	A->RegisterWithGameInstance(WorldContextObject);
	A->World = WorldContextObject;
	A->bRelease = true;
	return A;
}

UPurpleDoneAction* UPurpleDoneAction::DeactivateLicense(UObject* WorldContextObject)
{
	UPurpleDoneAction* A = NewObject<UPurpleDoneAction>();
	A->RegisterWithGameInstance(WorldContextObject);
	A->World = WorldContextObject;
	A->bRelease = false;
	return A;
}

UPurpleDoneAction* UPurpleDoneAction::CheckFeature(UObject* WorldContextObject, const FString& Code)
{
	UPurpleDoneAction* A = NewObject<UPurpleDoneAction>();
	A->RegisterWithGameInstance(WorldContextObject);
	A->World = WorldContextObject;
	A->bFeature = true;
	A->Feature = Code;
	return A;
}

void UPurpleDoneAction::Activate()
{
	UPurpleSubsystem* Purple = SubsystemFor(World.Get());
	TWeakObjectPtr<UPurpleDoneAction> Self(this);
	FOnPurpleDone Then = FOnPurpleDone::CreateLambda([Self](bool bOk, const FString& Message)
	{
		if (!Self.IsValid()) return;
		Self->Done.Broadcast(bOk, Message);
		Self->SetReadyToDestroy();
	});
	if (!Purple)
	{
		Then.Execute(false, TEXT("purple isn't available here: there's no game instance."));
		return;
	}
	if (bFeature) Purple->CheckFeature(Feature, MoveTemp(Then));
	else if (bRelease) Purple->Release(MoveTemp(Then));
	else Purple->Deactivate(MoveTemp(Then));
}

UPurpleUpdateAction* UPurpleUpdateAction::CheckForUpdates(UObject* WorldContextObject)
{
	UPurpleUpdateAction* A = NewObject<UPurpleUpdateAction>();
	A->RegisterWithGameInstance(WorldContextObject);
	A->World = WorldContextObject;
	return A;
}

void UPurpleUpdateAction::Activate()
{
	UPurpleSubsystem* Purple = SubsystemFor(World.Get());
	TWeakObjectPtr<UPurpleUpdateAction> Self(this);
	FOnPurpleUpdateChecked Then = FOnPurpleUpdateChecked::CreateLambda([Self](const FPurpleUpdate& Update)
	{
		if (!Self.IsValid()) return;
		Self->Done.Broadcast(Update);
		Self->SetReadyToDestroy();
	});
	if (!Purple)
	{
		FPurpleUpdate Update;
		Update.Error = TEXT("purple isn't available here: there's no game instance.");
		Then.Execute(Update);
		return;
	}
	Purple->CheckForUpdates(MoveTemp(Then));
}

UPurpleUsageAction* UPurpleUsageAction::RecordUsage(UObject* WorldContextObject, int32 Amount)
{
	UPurpleUsageAction* A = NewObject<UPurpleUsageAction>();
	A->RegisterWithGameInstance(WorldContextObject);
	A->World = WorldContextObject;
	A->Amount = Amount;
	return A;
}

void UPurpleUsageAction::Activate()
{
	UPurpleSubsystem* Purple = SubsystemFor(World.Get());
	TWeakObjectPtr<UPurpleUsageAction> Self(this);
	FOnPurpleUsage Then = FOnPurpleUsage::CreateLambda([Self](const FPurpleUsage& Usage)
	{
		if (!Self.IsValid()) return;
		Self->Done.Broadcast(Usage);
		Self->SetReadyToDestroy();
	});
	if (!Purple)
	{
		FPurpleUsage Usage;
		Usage.ErrorCode = TEXT("not_activated");
		Usage.Message = TEXT("purple isn't available here: there's no game instance.");
		Then.Execute(Usage);
		return;
	}
	Purple->RecordUsage(Amount, MoveTemp(Then));
}
