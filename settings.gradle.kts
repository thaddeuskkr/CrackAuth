pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        maven("https://maven.fabricmc.net/")
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
        maven("https://repo.papermc.io/repository/maven-public/")
        maven("https://maven.fabricmc.net/")
    }
}

plugins {
    id("fabric-loom") version "1.19.7"
}

rootProject.name = "CrackAuth"

// Fabric builds one target per Minecraft minor version, like Moonbase. Each target project lives in its own directory
// and shares fabric/build.gradle.kts.
val fabricTargets = listOf("26.1", "26.2", "26.3", "26.4")
val selected = providers.gradleProperty("fabricTargets").orNull?.split(',')?.map(String::trim)?.toSet()

include("common", "velocity")
for (target in fabricTargets.filter { selected == null || it in selected }) {
    include("fabric-$target")
    project(":fabric-$target").apply {
        projectDir = file("fabric/targets/$target")
        buildFileName = "../../build.gradle.kts"
    }
}
