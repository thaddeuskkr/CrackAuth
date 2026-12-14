plugins {
    java
    id("net.fabricmc.fabric-loom")
}

// One target per Minecraft minor version, built against the first release of that minor version, using the same
// Fabric API and Loader versions as Moonbase's Fabric targets.
val minecraftVersion = project.name.removePrefix("fabric-")
val (fabricApiVersion, fabricLoaderVersion) = when (minecraftVersion) {
    "26.1" -> "0.145.1+26.1" to "0.18.4"
    "26.2" -> "0.161.1+26.2" to "0.18.4"
    "26.3" -> "0.161.0+26.3" to "0.19.5"
    "26.4" -> "0.169.2+26.4" to "0.20.1"
    else -> error("Unsupported Fabric target: $minecraftVersion")
}

sourceSets {
    main {
        java.setSrcDirs(listOf(
            rootProject.file("fabric/src/main/java"),
            rootProject.file("minecraft-common/src/main/java"),
            rootProject.file("common/src/main/java")
        ))
        resources.setSrcDirs(listOf(
            rootProject.file("fabric/src/main/resources"),
            rootProject.file("minecraft-common/src/main/resources")
        ))
    }
    test {
        java.setSrcDirs(listOf(
            rootProject.file("fabric/src/test/java"),
            rootProject.file("minecraft-common/src/test/java")
        ))
        resources.setSrcDirs(emptyList<File>())
    }
}

dependencies {
    minecraft("com.mojang:minecraft:$minecraftVersion")
    implementation("net.fabricmc:fabric-loader:$fabricLoaderVersion")
    implementation("net.fabricmc.fabric-api:fabric-api:$fabricApiVersion")
    testImplementation(platform("org.junit:junit-bom:6.0.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("net.fabricmc:fabric-loader-junit:$fabricLoaderVersion")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks {
    test {
        workingDir(layout.buildDirectory.dir("test-run").get().asFile.also { it.mkdirs() })
        systemProperty("fabric.side", "server")
    }
    processResources {
        val substitutions = mapOf("version" to project.version, "minecraftVersion" to minecraftVersion,
            "javaVersion" to 25, "fabricApiVersion" to fabricApiVersion, "fabricLoaderVersion" to fabricLoaderVersion)
        inputs.properties(substitutions)
        filesMatching("fabric.mod.json") { expand(substitutions) }
    }
    jar {
        archiveFileName.set("CrackAuth-Fabric-$minecraftVersion-${project.version}.jar")
    }
}
