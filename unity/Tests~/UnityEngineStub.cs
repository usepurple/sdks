// A stand-in for the few UnityEngine types the package uses, so CI can compile it with C# 9 without Unity.
namespace UnityEngine {
  public static class Application { public static string version => "1.0.0"; public static string persistentDataPath => "/tmp"; public static string companyName => "Acme"; public static string productName => "Acme Edit"; public static string identifier => "com.acme.edit"; }
  public static class SystemInfo { public static string deviceName => "Test"; }
  public static class Debug { public static void Log(object o) {} }
  public class MonoBehaviour {}
  public class SerializeFieldAttribute : System.Attribute {}
}
