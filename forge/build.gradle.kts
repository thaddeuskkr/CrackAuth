plugins {
    java
    id("net.minecraftforge.gradle")
}

// Build release jars against the first Forge release for each minor. Test patches separately.
// Forge raises its major version with every Minecraft release, so the accepted range covers that minor's majors.
val minecraftVersion = project.name.removePrefix("forge-")
// Forge, unlike NeoForge, doesn't describe a mod's data pack itself, so pack.mcmeta carries that release's format.
val (forgeVersion, forgeVersionRange, dataPackFormat) = when (minecraftVersion) {
    "26.3" -> Triple("26.3-66.0.0", "[66,67)", 121)
    "26.4" -> Triple("26.4-67.0.0", "[67,69)", 129)
    "26.4.1" -> Triple("26.4.1-68.0.0", "[67,69)", 129)
    else -> error("Unsupported Forge target: $minecraftVersion")
}
val minecraftVersionRange = minecraftVersion.split('.').let { (major, minor) -> "[$major.$minor,$major.${minor.toInt() + 1})" }

sourceSets {
    main {
        java.setSrcDirs(listOf(
            rootProject.file("forge/src/main/java"),
            rootProject.file("minecraft-common/src/main/java"),
            rootProject.file("common/src/main/java")
        ))
        resources.setSrcDirs(listOf(
            rootProject.file("forge/src/main/resources"),
            rootProject.file("minecraft-common/src/main/resources")
        ))
    }
    test {
        java.setSrcDirs(listOf(
            rootProject.file("forge/src/test/java"),
            rootProject.file("minecraft-common/src/test/java")
        ))
        resources.setSrcDirs(emptyList<File>())
    }
}

minecraft {
    runs {
        register("server") {
            workingDir.convention(layout.buildDirectory.dir("run"))
            args("--nogui")
            mods {
                register("crackauth") { source(sourceSets.main.get()) }
            }
        }
    }
}

repositories {
    minecraft.mavenizer(this)
    maven(fg.forgeMaven)
    maven(fg.minecraftLibsMaven)
    mavenCentral()
}

dependencies {
    implementation(minecraft.dependency("net.minecraftforge:forge:$forgeVersion"))
    testImplementation(platform("org.junit:junit-bom:6.0.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks {
    processResources {
        val substitutions = mapOf("version" to project.version, "minecraftVersionRange" to minecraftVersionRange,
            "forgeVersionRange" to forgeVersionRange, "javaVersion" to 25, "dataPackFormat" to dataPackFormat)
        inputs.properties(substitutions)
        filesMatching(listOf("META-INF/mods.toml", "pack.mcmeta")) { expand(substitutions) }
    }
    jar {
        archiveFileName.set("CrackAuth-Forge-$minecraftVersion-${project.version}.jar")
        manifest {
            attributes["MixinConfigs"] = "crackauth.mixins.json"
        }
    }
}
