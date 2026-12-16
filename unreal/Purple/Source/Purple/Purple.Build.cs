// purple for Unreal Engine: the C library (Private/purple_c, a copy of the SDKs' c/ folder) with a game
// instance subsystem and Blueprint nodes on top.
using System.IO;
using UnrealBuildTool;

public class Purple : ModuleRules
{
    public Purple(ReadOnlyTargetRules Target) : base(Target)
    {
        PCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs;
        // The C library's files keep their own static helpers, so each compiles on its own.
        bUseUnity = false;
        PublicDependencyModuleNames.AddRange(new[] { "Core", "CoreUObject", "Engine", "EngineSettings" });
        PrivateIncludePaths.Add(Path.Combine(ModuleDirectory, "Private", "purple_c", "include"));

        if (Target.Platform == UnrealTargetPlatform.Mac)
        {
            // macOS ships libcurl.
            PublicSystemLibraries.Add("curl");
            PublicFrameworks.AddRange(new[] { "IOKit", "CoreFoundation", "CFNetwork", "Security" });
        }
        else
        {
            // The engine's own libcurl, as its HTTP module uses it.
            AddEngineThirdPartyPrivateStaticDependencies(Target, "OpenSSL", "libcurl", "nghttp2", "zlib");
            if (Target.Platform == UnrealTargetPlatform.Win64) PublicSystemLibraries.Add("advapi32.lib");
        }
    }
}
