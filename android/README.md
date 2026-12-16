# purple for Android

purple licensing for Android apps sold outside Google Play: activate license keys, check them offline with replies
signed by your workspace's Ed25519 key, run free trials, share floating seats and record usage. Android 8.0 (API 26)
and later, in Java or Kotlin. It's built on [purple for Java and Kotlin](../java/), so the calls and answers are the
same, and it behaves exactly like every other purple SDK.

```kotlin
// build.gradle.kts
dependencies { implementation("dev.usepurple:purple-android:1.0.0") }
```

The library asks for the `INTERNET` permission, so there's nothing to add to your manifest.

```kotlin
import dev.usepurple.*
import dev.usepurple.android.PurpleAndroid
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

val purple = PurpleAndroid.create(context, PurpleOptions()
    .productId("prod_...")
    .publicKeys("YOUR_PUBLIC_KEY")
    .appVersion(BuildConfig.VERSION_NAME))

lifecycleScope.launch {
    val state = withContext(Dispatchers.IO) { purple.check() }
    if (!state.isValid) showLicenseScreen(state.reason.code(), state.message)
}
```

`PurpleAndroid.create` sets up what's different on a phone or tablet:

- The device ID comes from the device's `ANDROID_ID`, which stays the same when the app is reinstalled. A factory reset
  gives the device a new one, so it counts as a new device.
- The device name is the maker and model, such as "Google Pixel 9", so your customers recognize it on their
  customer page.
- The key and the last signed reply are kept in the app's no-backup folder, so a backup restored on another device
  doesn't bring the activation with it.
- The tamper check sends a hash of your installed APK. That hash is what you register as an official build when
  "Only official builds" is on, so a rebuilt or re-signed APK counts as modified.
- The virtual machine check recognizes the Android emulator, so a tier or key can refuse it (reason `vm_limit`).
- Business deployment by IT, which reads the key from the computer's settings, doesn't apply on Android and is off.

Calls block and must not run on the main thread: use `Dispatchers.IO`, an `ExecutorService` or a `WorkManager` job.
Everything else is in the [Java and Kotlin README](../java/): features per tier, checks at the moment a feature is used
(`checkFeature`), checks in many places (`verify`), usage-based licenses, protected
content, floating seats, trials and license files for devices that never go online.

Updates: purple's releases are for Mac, Windows and Linux, so an Android app only sees files uploaded for any platform.
Most Android apps sold outside Google Play ship through their own store or an installer, and use purple for the license.

See `../README.md` for how every purple SDK behaves. MIT License. Copyright (c) 2026 Fuse Labs.
