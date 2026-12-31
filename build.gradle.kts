plugins {
    id("com.skillsjars.gradle-plugin") version "0.2.1"
    kotlin("jvm") version "2.5.0"
    kotlin("plugin.spring") version "2.5.0"
    kotlin("plugin.power-assert") version "2.5.0"
    id("org.springframework.boot") version "4.2.1"
    id("io.spring.dependency-management") version "1.1.7"
    id("gg.jte.gradle") version("3.3.0")
}

kotlin {
    jvmToolchain(25)
}

jte {
    generate()
    binaryStaticContent = true
    jteExtension("gg.jte.models.generator.ModelExtension") {
        property("language", "Kotlin")
    }
}

dependencies {
    runtimeOnly(kotlin("reflect"))

    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-security-oauth2-authorization-server")
    // need a way to customize the SecurityFilterChain
//    implementation("org.springaicommunity:mcp-authorization-server-spring-boot:0.1.5")
    implementation("org.springaicommunity:mcp-authorization-server:0.1.15")

    implementation("gg.jte:jte-spring-boot-starter-4:3.3.0")
    implementation("gg.jte:jte-runtime:3.3.0")
    implementation("gg.jte:jte-models-runtime:3.3.0")
    compileOnly("gg.jte:jte-kotlin:3.3.0")
    jteGenerate("gg.jte:jte-models:3.3.0")

    runtimeOnly("org.webjars:webjars-locator-lite:1.1.5")
    runtimeOnly("org.webjars.npm:tailwindcss__browser:4.3.4")

    testImplementation(kotlin("test"))
    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.springframework.boot:spring-boot-webmvc-test")
    testImplementation("org.springframework.security:spring-security-test")
    testRuntimeOnly("org.springframework.boot:spring-boot-devtools")
}

tasks.withType<Test> {
    useJUnitPlatform()
}

// Agent Skills, extracted with ./gradlew extractSkillsJars
dependencies {
    skill("com.jamesward:skills:0.0.35")
}

skillsjars {
    outputDir.set(layout.projectDirectory.dir(".kiro/skills"))
}
