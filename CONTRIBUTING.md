# Contributing

Thanks for helping. Bug reports and pull requests are welcome.

- Every SDK behaves the same way, as described in README.md, and passes the shared vectors in testdata/. A change to
  how one SDK decides something belongs in all of them.
- Run the SDK's tests before sending a change (each SDK's README says how). CI runs all of them on Linux and macOS.
- unity/Runtime holds a copy of the .NET SDK's code, and unreal/Purple/Source/Purple/Private/purple_c a copy of the C
  library. Change the originals in dotnet/ and c/; the copies are refreshed for each release.

For anything about your account or keys, write to support@fuselabssoftware.com rather than opening an issue.
