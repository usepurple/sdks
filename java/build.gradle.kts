plugins {
    `java-library`
    `maven-publish`
    signing
}

group = "dev.usepurple"
version = "1.3.0"

java {
    withSourcesJar()
    withJavadocJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(11)
    options.encoding = "UTF-8"
}

tasks.withType<Javadoc>().configureEach {
    (options as StandardJavadocDocletOptions).addStringOption("Xdoclint:none", "-quiet")
}

val vectors by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the shared purple test vectors."
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("dev.usepurple.PurpleTest")
    args(listOfNotNull(file("../testdata").path, System.getenv("PURPLE_FIXTURE")))
}

tasks.named("check") { dependsOn(vectors) }

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "purple"
            from(components["java"])
            pom {
                name.set("purple")
                description.set("License keys, activations and updates for apps sold with purple.")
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
        sign(publishing.publications["maven"])
    }
}
