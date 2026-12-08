using UnityEngine;
using UsePurple;

/// Checks the license at launch. Put it on an object in your first scene, fill in the product ID and public key, and
/// show your own key entry screen where this logs.
public class LicenseCheck : MonoBehaviour
{
    [SerializeField] string productId = "prod_...";
    [SerializeField] string publicKey = "YOUR_PUBLIC_KEY";   // Settings, Developers, Signing keys

    PurpleClient purple;

    async void Start()
    {
        purple = new PurpleClient(PurpleUnity.Options(productId, publicKey));
        var state = await purple.CheckAsync();   // online if possible, the saved signed reply if not
        if (state.Valid) Debug.Log($"Licensed: {state.License?.Tier}");
        else Debug.Log($"Show the license screen: {state.Reason} {state.Message}");
    }

    /// Call this from your key entry screen.
    public async void Activate(string key)
    {
        var state = await purple.ActivateAsync(key);
        Debug.Log(state.Valid ? "Activated" : $"Not activated: {state.Message}");
    }

    async void OnApplicationQuit()
    {
        // Floating keys: give the seat back so another computer can use it.
        if (purple != null) await purple.ReleaseAsync();
    }
}
