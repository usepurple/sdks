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
	VmLimit,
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

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	TArray<FString> Features;
};

USTRUCT(BlueprintType, meta = (ToolTip = "A usage-based key's count. From Record Usage, bOk says purple counted the units."))
struct PURPLE_API FPurpleUsage
{
	GENERATED_BODY()

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	bool bOk = false;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "Units allowed this period, or -1 for no limit."))
	int64 Limit = -1;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	int64 Used = 0;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "Units left, or -1 for no limit."))
	int64 Left = -1;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "month or year, or empty when the count never starts again."))
	FString Period;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "When the count starts again, or empty."))
	FString ResetsAt;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "Why not: usage_limit, unreachable, not_activated, or purple's code for the key."))
	FString ErrorCode;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Message;
};

USTRUCT(BlueprintType, meta = (ToolTip = "The bundle a key comes from. bFound is false for a key made for this game alone."))
struct PURPLE_API FPurpleBundle
{
	GENERATED_BODY()

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	bool bFound = false;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Id;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Name;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString TierId;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Tier;
};

USTRUCT(BlueprintType, meta = (ToolTip = "The answer to Check For Updates."))
struct PURPLE_API FPurpleUpdate
{
	GENERATED_BODY()

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "A newer version this copy may have."))
	bool bAvailable = false;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "Show the Beta toggle only when this is true."))
	bool bBetaAllowed = false;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "stable or beta."))
	FString Channel;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Version;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Build;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString ReleasedAt;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "in_app: download and install the file. manual: open PageUrl for the player."))
	FString Install;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "The player must update before playing again."))
	bool bCritical = false;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString PageUrl;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "The file, or empty for manual updates without a file."))
	FString Url;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString Filename;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "The file's size in bytes."))
	int64 Size = 0;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "The file's SHA-256, to check the download."))
	FString Sha256;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "A newer version the key doesn't cover."))
	FString BlockedVersion;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString BlockedMessage;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "Why the check failed, if it did."))
	FString Error;

	UPROPERTY(BlueprintReadOnly, Category = "purple", meta = (ToolTip = "Release notes in Markdown."))
	FString Notes;

	UPROPERTY(BlueprintReadOnly, Category = "purple")
	FString NotesHtml;
};

DECLARE_DELEGATE_OneParam(FOnPurpleChecked, const FPurpleState&);
DECLARE_DELEGATE_OneParam(FOnPurpleUpdateChecked, const FPurpleUpdate&);
DECLARE_DELEGATE_OneParam(FOnPurpleUsage, const FPurpleUsage&);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FOnPurpleStateChanged, const FPurpleState&, State);
DECLARE_DELEGATE_TwoParams(FOnPurpleDone, bool /* bOk */, const FString& /* Message */);
