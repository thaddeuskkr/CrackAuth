plugins {
    java
    id("com.gradleup.shadow")
}

dependencies {
    implementation(project(":common"))
    implementation("com.fasterxml.jackson.core:jackson-core")
    implementation(enforcedPlatform("com.fasterxml.jackson:jackson-bom:2.23.1"))
    implementation("com.yubico:webauthn-server-core:2.10.1") { exclude(group = "org.slf4j") }

    // Resolve Yubico's version ranges consistently across the proxy and test runtimes.
    constraints {
        implementation("com.upokecenter:cbor:4.5.6")
        implementation("org.apache.httpcomponents.client5:httpclient5:5.7")
        implementation("com.google.guava:guava:33.8.0-jre")
    }
    compileOnly("com.velocitypowered:velocity-api:4.1.0-SNAPSHOT")
    annotationProcessor("com.velocitypowered:velocity-api:4.1.0-SNAPSHOT")
    compileOnly("net.luckperms:api:5.5")

    implementation("org.mariadb.jdbc:mariadb-java-client:3.5.8") {
        exclude(group = "org.slf4j", module = "slf4j-api")
    }
    implementation("com.zaxxer:HikariCP:7.0.2") {
        exclude(group = "org.slf4j", module = "slf4j-api")
    }
    implementation("org.yaml:snakeyaml:2.6")
    implementation("org.bouncycastle:bcprov-jdk18on:1.84")

    testImplementation(platform("org.junit:junit-bom:6.0.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("com.velocitypowered:velocity-api:4.1.0-SNAPSHOT")
    testImplementation("com.h2database:h2:2.3.232")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

val artifactVersion = project.version.toString()
val buildInfoDirectory = layout.buildDirectory.dir("generated/sources/build-info/java")
val generateBuildInfo = tasks.register("generateBuildInfo") {
    inputs.property("version", artifactVersion)
    outputs.dir(buildInfoDirectory)
    doLast {
        val file = buildInfoDirectory.get().file("dev/tkkr/crackauth/velocity/BuildInfo.java").asFile
        file.parentFile.mkdirs()
        file.writeText("""package dev.tkkr.crackauth.velocity;

final class BuildInfo {
    static final String VERSION = "$artifactVersion";

    private BuildInfo() {
    }
}
""")
    }
}
sourceSets.main { java.srcDir(buildInfoDirectory) }
tasks.named("compileJava") { dependsOn(generateBuildInfo) }

// The website lives in web/ (React, Tailwind CSS and shadcn/ui) and is built with npm into the jar's web/ folder.
val webDirectory = rootProject.file("web")
val npmInstall = tasks.register<Exec>("npmInstall") {
    description = "Installs the website's npm dependencies"
    workingDir(webDirectory)
    commandLine("npm", "ci", "--no-audit", "--no-fund")
    inputs.file(webDirectory.resolve("package-lock.json"))
    outputs.file(webDirectory.resolve("node_modules/.package-lock.json"))
}
val buildWeb = tasks.register<Exec>("buildWeb") {
    description = "Builds the website into web/dist"
    dependsOn(npmInstall)
    workingDir(webDirectory)
    commandLine("npm", "run", "build")
    inputs.dir(webDirectory.resolve("src"))
    inputs.dir(webDirectory.resolve("public"))
    inputs.dir(webDirectory.resolve("tests"))
    inputs.file(webDirectory.resolve("playwright.config.ts"))
    inputs.files(listOf("index.html", "package.json", "package-lock.json", "vite.config.ts", "tsconfig.json",
        "tsconfig.app.json", "tsconfig.node.json", "components.json").map { webDirectory.resolve(it) })
    outputs.dir(webDirectory.resolve("dist"))
}

tasks {
    test {
        if (providers.environmentVariable("CRACKAUTH_TEST_JDBC").isPresent) {
            doNotTrackState("The migration tests run against an external database")
        }
    }
    processResources {
        inputs.property("version", artifactVersion)
        from(buildWeb) {
            into("web")
        }
    }
    jar {
        archiveClassifier.set("dev")
    }
    shadowJar {
        archiveClassifier.set("")
        archiveFileName.set("CrackAuth-Velocity-$artifactVersion.jar")
        for (name in listOf("com.yubico", "com.fasterxml.jackson", "com.upokecenter", "com.google.common",
                "org.apache.hc")) {
            relocate(name, "dev.tkkr.crackauth.libs.$name")
        }
        relocate("com.zaxxer.hikari", "dev.tkkr.crackauth.libs.hikari")
        relocate("org.mariadb.jdbc", "dev.tkkr.crackauth.libs.mariadb")
        relocate("org.yaml.snakeyaml", "dev.tkkr.crackauth.libs.snakeyaml")
        relocate("org.bouncycastle", "dev.tkkr.crackauth.libs.bouncycastle")
        // BouncyCastle ships a signed jar; its signature files would make the merged jar fail verification.
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/*.EC", "META-INF/versions/*/OSGI-INF/**")
        // Let the service transformer see every provider before duplicate resources are discarded.
        filesMatching("META-INF/services/**") {
            duplicatesStrategy = DuplicatesStrategy.INCLUDE
        }
        mergeServiceFiles()
        // Keep only the BouncyCastle classes CrackAuth uses; the driver, pool and YAML parser load classes reflectively.
        minimize {
            exclude(dependency("com.yubico:.*:.*"))
            exclude(dependency("org.mariadb.jdbc:.*:.*"))
            exclude(dependency("com.zaxxer:.*:.*"))
            exclude(dependency("org.yaml:.*:.*"))
            exclude(project(":common"))
        }
    }
    build {
        dependsOn(shadowJar)
    }
}
