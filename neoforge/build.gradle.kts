plugins {
    java
    id("net.neoforged.moddev")
}

// One target per Minecraft minor version, built against the NeoForge release Moonbase's NeoForge targets use, and
// accepting that minor's later patch releases.
val minecraftVersion = project.name.removePrefix("neoforge-")
val neoForgeVersion = when (minecraftVersion) {
    "26.3" -> "26.3.0.119"
    "26.4" -> "26.4.0.4-beta"
    else -> error("Unsupported NeoForge target: $minecraftVersion")
}
val minecraftVersionRange = minecraftVersion.split('.').let { (major, minor) -> "[$major.$minor,$major.${minor.toInt() + 1})" }

sourceSets {
    main {
        java.setSrcDirs(listOf(
            rootProject.file("neoforge/src/main/java"),
            rootProject.file("minecraft-common/src/main/java"),
            rootProject.file("common/src/main/java")
        ))
        resources.setSrcDirs(listOf(
            rootProject.file("neoforge/src/main/resources"),
            rootProject.file("minecraft-common/src/main/resources")
        ))
    }
    test {
        java.setSrcDirs(listOf(
            rootProject.file("neoforge/src/test/java"),
            rootProject.file("minecraft-common/src/test/java")
        ))
        resources.setSrcDirs(emptyList<File>())
    }
}

neoForge {
    version = neoForgeVersion
    mods {
        register("crackauth") { sourceSet(sourceSets.main.get()) }
    }
    runs {
        register("server") {
            server()
            gameDirectory = layout.buildDirectory.dir("run")
        }
    }
    // The tests start Minecraft through FML with every mixin applied.
    unitTest {
        enable()
        testedMod = mods.getByName("crackauth")
    }
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:6.0.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks {
    processResources {
        val substitutions = mapOf("version" to project.version, "minecraftVersionRange" to minecraftVersionRange,
            "javaVersion" to 25)
        inputs.properties(substitutions)
        filesMatching("META-INF/neoforge.mods.toml") { expand(substitutions) }
    }
    jar {
        archiveFileName.set("CrackAuth-NeoForge-$minecraftVersion-${project.version}.jar")
    }
}
