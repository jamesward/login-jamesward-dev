package com.jamesward

import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.context.annotation.Bean
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.http.HttpMethod
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.web.SecurityFilterChain
import org.springframework.web.servlet.function.router
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import kotlin.test.Test

@ExtendWith(OutputCaptureExtension::class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = ["DYNO=web.1"])
class LoggingTest {

    @TestConfiguration
    class Broken {
        @Bean
        fun brokenRoute() = router { GET("/broken") { throw IllegalStateException("a defect") } }

        @Bean
        @Order(Ordered.HIGHEST_PRECEDENCE)
        fun brokenIsOpen(http: HttpSecurity): SecurityFilterChain =
            http.securityMatcher("/broken").authorizeHttpRequests { it.requestMatchers(HttpMethod.GET, "/broken").permitAll() }.build()
    }

    @LocalServerPort
    var port: Int = 0

    @Test
    fun `a defect is one ERROR line, with its stack trace and the request's id`(output: CapturedOutput) {
        val request = HttpRequest.newBuilder(URI("http://localhost:$port/broken")).header("X-Request-ID", "req-1").build()
        HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.discarding())
        val errors = output.out.lines().filter { it.contains("\"level\":\"ERROR\"") && it.contains("a defect") }

        assert(errors.size == 1)
        assert(errors.single().contains("\"request_id\":\"req-1\""))
        assert(errors.single().contains("\"stack_trace\":"))
    }

    @Test
    fun `a dyno without its signing key says so`(output: CapturedOutput) {
        assert(output.all.contains("JWK_RSA_PRIVATE_KEY isn't set"))
    }
}
