#pragma once

#include "CoreMinimal.h"
#include "Subsystems/GameInstanceSubsystem.h"
#include "TimerManager.h"
#include "PurpleTypes.h"
#include "PurpleSubsystem.generated.h"

class FPurpleHandle;

/**
 * purple licensing for the game. Configure it once (in your game instance or first level), then Check at launch:
 *
 *     UPurpleSubsystem* Purple = GetGameInstance()->GetSubsystem<UPurpleSubsystem>();
 *     Purple->Configure(TEXT("prod_..."), { TEXT("YOUR_PUBLIC_KEY") }, TEXT("2.4.0"));
 *     Purple->Check(FOnPurpleChecked::CreateUObject(this, &AMyGameMode::OnLicense));
 *
 * Network calls run off the game thread; callbacks come back on the game thread. Floating keys check in on their own
 * while the game runs and give their seat back when it quits. Blueprints: the purple nodes (Check License, Activate
 * License, Start Trial, Release Seat) and the On License Changed event.
 */
UCLASS()
class PURPLE_API UPurpleSubsystem : public UGameInstanceSubsystem
{
	GENERATED_BODY()

public:
	virtual void Deinitialize() override;

	/** Set up purple. ProductId: the product's page in the dashboard. PublicKeys: Settings, Developers, Signing keys.
	 *  ApiBase: leave empty for purple's own address, or your domain. Proxy: leave empty for HTTPS_PROXY, then the
	 *  computer's own setting; "none" to always go direct; or a proxy like "http://proxy.corp:3128". Returns false (and
	 *  logs why) if it can't start.
	 *  A license key an IT department sets for the whole company is used automatically (see ManagedKey). On Windows it
	 *  is read from HKLM\SOFTWARE\Policies\<Company Name>\<Project Name>, from Project Settings, Description. */
	UFUNCTION(BlueprintCallable, Category = "purple")
	bool Configure(const FString& ProductId, const TArray<FString>& PublicKeys, const FString& AppVersion, const FString& ApiBase = TEXT(""), const FString& Proxy = TEXT(""), bool bAntiDebug = false);

	/** The license key IT set for this game on this computer, or empty. Check activates it silently. */
	UFUNCTION(BlueprintPure, Category = "purple")
	FString ManagedKey() const;

	/** Protected content: a value the seller set in purple, sent only to activated copies and sealed for this computer.
	 *  Empty when there's no such value, or the license isn't valid right now (offline checks included). */
	UFUNCTION(BlueprintCallable, Category = "purple")
	FString ProtectedValue(const FString& Name) const;

	UFUNCTION(BlueprintPure, Category = "purple")
	static bool HasFeature(const FPurpleState& State, const FString& Code);

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (ToolTip = "Check the saved signed reply again, offline and instantly, and the feature too when Feature isn't empty. Call it from several places that matter, not only at launch."))
	bool Verify(const FString& Feature = TEXT(""));

	void CheckFeature(const FString& Code, FOnPurpleDone Done);

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (ToolTip = "A rotating checkpoint. Place it in many parts of the game with a different name each time. It needs a valid license (and Feature when it isn't empty), and in each version about half of the names also check that the game's signature is intact."))
	bool Checkpoint(const FString& Name, const FString& Feature = TEXT(""));

	UFUNCTION(BlueprintPure, Category = "purple", meta = (ToolTip = "True while a debugger is attached to the game."))
	static bool DebuggerAttached();

	UFUNCTION(BlueprintPure, Category = "purple")
	bool IsConfigured() const;

	UFUNCTION(BlueprintCallable, Category = "purple")
	FPurpleUsage Usage();

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (ToolTip = "The bundle this key comes from, when it unlocks several apps. Tier on the State is this game's own tier."))
	FPurpleBundle Bundle();

	void RecordUsage(int32 Amount, FOnPurpleUsage Done);

	/** Check with purple, or from the saved reply when purple can't be reached. At launch. */
	void Check(FOnPurpleChecked Done);
	/** Activate a key on this computer, when the player enters it. */
	void Activate(const FString& LicenseKey, FOnPurpleChecked Done);
	/** Start the free trial on this computer, or pick up the one it already has. */
	void StartTrial(FOnPurpleChecked Done);
	/** Floating keys: give this copy's seat back now, keeping the key. The next Check takes one again. */
	void Release(FOnPurpleDone Done);
	/** Free this computer's seat and forget the key. */
	void Deactivate(FOnPurpleDone Done);

	/** Decide from the saved reply only, without the network (instant). */
	UFUNCTION(BlueprintCallable, Category = "purple")
	FPurpleState Status();

	/** The latest answer from any call. */
	UFUNCTION(BlueprintPure, Category = "purple")
	FPurpleState GetLastState() const { return LastState; }

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (ToolTip = "Offline activation for a computer that never goes online: this computer's activation request, as text to save to a file. The player uploads it on their customer page from any computer that's online and gets a license file back."))
	FString OfflineRequest() const;

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (ToolTip = "Offline activation: the license file's text. It's checked (signature, product, this computer) and, if it's good, saved like an online activation."))
	FPurpleState ImportLicenseFile(const FString& Text);

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (ToolTip = "Forget the key on this computer without telling purple."))
	void Forget();

	void CheckForUpdates(FOnPurpleUpdateChecked Done);

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (ToolTip = "The game's Beta toggle, saved on this computer. Check For Updates uses it."))
	void SetBeta(bool bOn);

	UFUNCTION(BlueprintPure, Category = "purple", meta = (ToolTip = "Whether the Beta toggle is on."))
	bool IsBeta() const;

	UFUNCTION(BlueprintPure, Category = "purple", meta = (ToolTip = "1 when the Beta toggle may be shown, 0 when not, and -1 before the first update check."))
	int32 BetaAllowed() const;

	/** This computer's fingerprint, the same in every purple SDK. */
	UFUNCTION(BlueprintPure, Category = "purple")
	FString DeviceId() const;

	/** Whenever an answer says something different about whether the game is licensed, including automatic check-ins
	 *  of floating keys (the seat was lost, or taken back). */
	UPROPERTY(BlueprintAssignable, Category = "purple")
	FOnPurpleStateChanged OnLicenseChanged;

private:
	TSharedPtr<FPurpleHandle, ESPMode::ThreadSafe> Handle;
	FPurpleState LastState;
	bool bHaveState = false;
	FTimerHandle Heartbeat;

	void RunState(TFunction<FPurpleState(FPurpleHandle&)> Work, FOnPurpleChecked Done);
	void RunDone(TFunction<bool(FPurpleHandle&, FString&)> Work, FOnPurpleDone Done);
	void Received(const FPurpleState& State);
	FPurpleState NotConfigured() const;
};
