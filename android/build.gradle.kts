plugins {
    id("com.android.library") version "8.7.3"
    `maven-publish`
    signing
}

group = "dev.usepurple"
version = "1.3.1"

android {
    namespace = "dev.usepurple.android"
    compileSdk = 35
    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

dependencies {
    api("dev.usepurple:purple:1.3.1")
}

publishing {
    publications {
        create<MavenPublication>("release") {
            artifactId = "purple-android"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("purple for Android")
                description.set("License keys, activations and usage for Android apps sold with purple.")
                url.set("https://usepurple.dev")
                licenses { license { name.set("MIT"); url.set("https://opensource.org/licenses/MIT") } }
                developers { developer { name.set("Fuse Labs"); email.set("support@fuselabssoftware.com") } }
                scm {
                    url.set("https://github.com/usepurple/sdks")
                    connection.set("scm:git:https://github.com/usepurple/sdks.git")
                }
            }
        }
    }
    repositories {
        maven {
            name = "release"
            url = uri(layout.buildDirectory.dir("release"))
        }
    }
}

signing {
    val key = System.getenv("SIGNING_KEY")
    if (key != null) {
        useInMemoryPgpKeys(key, System.getenv("SIGNING_PASSWORD") ?: "")
        afterEvaluate { sign(publishing.publications["release"]) }
    }
}
