#pragma once

#include "CoreMinimal.h"
#include "PurpleTypes.generated.h"

/** Why a license isn't valid. The same reasons as every purple SDK. */
UENUM(BlueprintType)
enum class EPurpleReason : uint8
{
	Ok,
	NoLicense,
	NotActivated,
	Expired,
	Disabled,
	WrongProduct,
	WrongDevice,
	OfflineTooLong,
	ClockChanged,
	BadSignature,
	Server,
	NoSeats,
	WrongVersion,
	NoLaunches,
	ActivationLimit,
	Tampered,
};

/** The answer to Check, Activate and Start Trial. */
USTRUCT(BlueprintType)
struct PURPLE_API FPurpleState
{
	GENERATED_BODY()

	/** Use the paid features. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	bool bValid = false;

	/** Why not, when bValid is false. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	EPurpleReason Reason = EPurpleReason::NoLicense;

	/** The reason as every purple SDK writes it: "no_license", "offline_too_long" and so on. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString ReasonName;

	/** purple's own words, to show the player. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Message;

	/** Decided from the saved reply, not from purple just now. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	bool bOffline = false;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString LicenseKey;

	/** Where to register the key first, if it must be. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString RegistrationUrl;

	/** purple's stable code when it refused this request just now (key_not_found, expired, no_seats...). */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString ErrorCode;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Tier;

	/** active, inactive, expired or disabled. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Status;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString ExpiresAt;

	/** When the saved reply stops working offline. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString ValidUntil;

	/** A free trial, not a bought key. It ends at ExpiresAt. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	bool bTrial = false;

	/** A floating key: this copy holds a seat while the game runs. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	bool bFloating = false;

	/** Floating keys: how often the plugin checks in while the game runs, in seconds (0 otherwise). */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	int32 HeartbeatSeconds = 0;

	/** -1 when the key isn't launch-limited. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	int32 LaunchesLeft = -1;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	bool bTestMode = false;

	/** The whole signed reply, as JSON. */
	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString LicenseJson;
};

DECLARE_DELEGATE_OneParam(FOnPurpleChecked, const FPurpleState&);
DECLARE_DELEGATE_TwoParams(FOnPurpleDone, bool /* bOk */, const FString& /* Message */);
