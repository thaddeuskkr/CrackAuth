import groovy.json.JsonSlurper

pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        maven("https://maven.fabricmc.net/")
        maven("https://maven.minecraftforge.net/")
        maven("https://maven.neoforged.net/releases/")
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
        maven("https://repo.papermc.io/repository/maven-public/")
        maven("https://maven.fabricmc.net/")
        maven("https://maven.neoforged.net/releases/")
    }
}

plugins {
    id("fabric-loom") version "1.19.7"
}

rootProject.name = "CrackAuth"

// Each mod loader builds one target per Minecraft minor version, like Moonbase. A target project lives in
// <loader>/targets/<minecraft> and shares <loader>/build.gradle.kts. The targets are listed in gradle/mod-targets.json,
// which CI reads too.
val modTargets = (JsonSlurper().parseText(
    providers.fileContents(layout.settingsDirectory.file("gradle/mod-targets.json")).asText.get()
) as Map<*, *>).map { (loader, versions) -> (loader as String) to (versions as List<*>).map { it as String } }
require(modTargets.all { (loader, _) -> loader in setOf("fabric", "forge", "neoforge") }) {
    "Unknown mod loader in gradle/mod-targets.json"
}

// CI builds each jar in its own job: -PreleaseBuildProjects=":forge-26.3" includes only that project.
val projectNames = listOf("common", "velocity") +
    modTargets.flatMap { (loader, versions) -> versions.map { "$loader-$it" } }
require(projectNames.size == projectNames.toSet().size) { "Duplicate target in gradle/mod-targets.json" }
val buildProjects = providers.gradleProperty("releaseBuildProjects").orNull?.let { projects ->
    val names = projects.trim().split(Regex("\\s+")).map { it.removePrefix(":") }.toSet()
    require(names.all { it in projectNames }) { "Unknown build projects: ${names - projectNames.toSet()}" }
    if ("velocity" in names) names + "common" else names
} ?: projectNames.toSet()

include(listOf("common", "velocity").filter { it in buildProjects })
for ((loader, versions) in modTargets) {
    for (version in versions.filter { "$loader-$it" in buildProjects }) {
        include("$loader-$version")
        project(":$loader-$version").apply {
            projectDir = file("$loader/targets/$version")
            buildFileName = "../../build.gradle.kts"
        }
    }
}
