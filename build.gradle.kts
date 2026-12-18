plugins {
    base
    id("com.gradleup.shadow") version "9.5.1" apply false
    id("net.minecraftforge.gradle") version "7.0.36" apply false
    id("net.neoforged.moddev") version "2.0.150" apply false
}

allprojects {
    group = "dev.tkkr.crackauth"
    version = providers.gradleProperty("projectVersion").get()
}

subprojects {
    plugins.withType<JavaPlugin> {
        extensions.configure<JavaPluginExtension> {
            toolchain.languageVersion.set(JavaLanguageVersion.of(25))
        }
        tasks.withType<JavaCompile>().configureEach {
            options.encoding = "UTF-8"
            options.release.set(25)
            options.compilerArgs.addAll(listOf("-Xlint:deprecation", "-Xlint:unchecked"))
        }
        tasks.withType<Test>().configureEach { useJUnitPlatform() }
        tasks.withType<Jar>().configureEach {
            from(rootProject.file("LICENSE")) { into("META-INF"); rename { "LICENSE-CrackAuth.txt" } }
            isPreserveFileTimestamps = false
            isReproducibleFileOrder = true
        }
    }
}

// Patch projects run checks only. Publish a single jar built against the minor's original release.
val releaseProjects = subprojects.filter { project ->
    project.name == "velocity" || project.name.count { it == '.' } == 1
}
tasks.register<Sync>("releaseArtifacts") {
    group = "build"
    description = "Stages the CrackAuth runtime jars in build/releases."
    duplicatesStrategy = DuplicatesStrategy.FAIL
    for (target in releaseProjects) {
        val jarTask = if (target.name == "velocity") "shadowJar" else "jar"
        dependsOn("${target.path}:$jarTask")
        from(target.layout.buildDirectory.dir("libs")) {
            include("CrackAuth-*-${target.version}.jar")
        }
    }
    into(layout.buildDirectory.dir("releases"))
}
