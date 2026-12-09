// Unity helpers for purple. The licensing itself is the same code as the .NET SDK (the other files in this folder are
// copies of dotnet/src/Purple), so a key behaves exactly as it does in every purple SDK.
using UnityEngine;

namespace UsePurple
{
    public static class PurpleUnity
    {
        /// <summary>
        /// Options with Unity's defaults filled in: the app version from Player Settings, the computer's name, and the
        /// saved state in Application.persistentDataPath. Set ProductId and PublicKeys, then pass it to PurpleClient.
        /// </summary>
        public static PurpleOptions Options(string productId, params string[] publicKeys)
        {
            return new PurpleOptions
            {
                ProductId = productId,
                PublicKeys = publicKeys,
                AppVersion = Application.version,
                DeviceName = SystemInfo.deviceName,
                Store = new FileStore(System.IO.Path.Combine(Application.persistentDataPath, "purple-license.json")),
                // Business deployment: on Windows IT sets the key at HKLM\SOFTWARE\Policies\<Company Name>\<Product Name>
                // (Project Settings, Player); on a Mac, in a configuration profile for the app's bundle identifier.
                Vendor = Application.companyName,
                AppName = Application.productName,
                BundleId = string.IsNullOrEmpty(Application.identifier) ? null : Application.identifier,
            };
        }
    }
}
