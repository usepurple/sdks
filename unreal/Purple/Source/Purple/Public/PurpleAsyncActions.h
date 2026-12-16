#pragma once

#include "CoreMinimal.h"
#include "Kismet/BlueprintAsyncActionBase.h"
#include "PurpleTypes.h"
#include "PurpleAsyncActions.generated.h"

DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FPurpleStatePin, const FPurpleState&, State);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_TwoParams(FPurpleDonePin, bool, bOk, const FString&, Message);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FPurpleUpdatePin, const FPurpleUpdate&, Update);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FPurpleUsagePin, const FPurpleUsage&, Usage);

/** Blueprint nodes for Check, Activate and Start Trial: they run off the game thread and fire Done with the answer. */
UCLASS()
class PURPLE_API UPurpleStateAction : public UBlueprintAsyncActionBase
{
	GENERATED_BODY()

public:
	UPROPERTY(BlueprintAssignable)
	FPurpleStatePin Done;

	/** Check the license with purple, or from the saved reply when purple can't be reached. */
	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Check License"))
	static UPurpleStateAction* CheckLicense(UObject* WorldContextObject);

	/** Activate a key on this computer. */
	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Activate License"))
	static UPurpleStateAction* ActivateLicense(UObject* WorldContextObject, const FString& LicenseKey);

	/** Start the free trial on this computer, or pick up the one it already has. */
	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Start Trial"))
	static UPurpleStateAction* StartTrial(UObject* WorldContextObject);

	virtual void Activate() override;

private:
	TWeakObjectPtr<UObject> World;
	FString Key;
	uint8 Kind = 0;
};

/** Blueprint nodes for Release Seat and Deactivate License. */
UCLASS()
class PURPLE_API UPurpleDoneAction : public UBlueprintAsyncActionBase
{
	GENERATED_BODY()

public:
	UPROPERTY(BlueprintAssignable)
	FPurpleDonePin Done;

	/** Floating keys: give this copy's seat back now, keeping the key. */
	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Release Seat"))
	static UPurpleDoneAction* ReleaseSeat(UObject* WorldContextObject);

	/** Free this computer's seat and forget the key. */
	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Deactivate License"))
	static UPurpleDoneAction* DeactivateLicense(UObject* WorldContextObject);

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Check Feature", ToolTip = "Ask purple, at the moment a premium feature is used, whether this copy may use it. bOk is true only when purple signs back this request's own one-time code. Offline, the saved reply decides."))
	static UPurpleDoneAction* CheckFeature(UObject* WorldContextObject, const FString& Code);

	virtual void Activate() override;

private:
	TWeakObjectPtr<UObject> World;
	bool bRelease = true;
	bool bFeature = false;
	FString Feature;
};

UCLASS(meta = (ToolTip = "The Blueprint node for Check For Updates."))
class PURPLE_API UPurpleUpdateAction : public UBlueprintAsyncActionBase
{
	GENERATED_BODY()

public:
	UPROPERTY(BlueprintAssignable)
	FPurpleUpdatePin Done;

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Check For Updates", ToolTip = "Ask purple whether there's a newer version this copy may have, on the channel the Beta toggle picks."))
	static UPurpleUpdateAction* CheckForUpdates(UObject* WorldContextObject);

	virtual void Activate() override;

private:
	TWeakObjectPtr<UObject> World;
};

UCLASS(meta = (ToolTip = "The Blueprint node for Record Usage."))
class PURPLE_API UPurpleUsageAction : public UBlueprintAsyncActionBase
{
	GENERATED_BODY()

public:
	UPROPERTY(BlueprintAssignable)
	FPurpleUsagePin Done;

	UFUNCTION(BlueprintCallable, Category = "purple", meta = (BlueprintInternalUseOnly = "true", WorldContext = "WorldContextObject", DisplayName = "Record Usage", ToolTip = "Usage-based keys: tell purple this copy used Amount units. Check bOk before doing the work."))
	static UPurpleUsageAction* RecordUsage(UObject* WorldContextObject, int32 Amount = 1);

	virtual void Activate() override;

private:
	TWeakObjectPtr<UObject> World;
	int32 Amount = 1;
};
