package com.jamesward

import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import gg.jte.generated.precompiled.StaticTemplates
import jakarta.servlet.Filter
import jakarta.servlet.http.HttpServletRequest
import org.slf4j.MDC
import org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer.mcpAuthorizationServer
import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator
import org.springframework.beans.factory.annotation.Value
import org.springframework.boot.ApplicationRunner
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.boot.runApplication
import org.springframework.context.annotation.Bean
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.core.env.Environment
import org.springframework.http.MediaType
import org.springframework.security.config.Customizer
import org.springframework.security.config.ObjectPostProcessor
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.DelegatingRegisteredClientRepository
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdMetadataDocumentRegisteredClientRepository
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdUrlValidator
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.DefaultClientMetadataValidator
import org.springframework.security.core.userdetails.User
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.crypto.factory.PasswordEncoderFactories
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationContext
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.converter.OAuth2ClientRegistrationRegisteredClientConverter
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.provisioning.InMemoryUserDetailsManager
import org.springframework.security.web.WebAttributes
import org.springframework.security.web.csrf.CsrfToken
import org.springframework.web.servlet.function.ServerResponse
import org.springframework.web.servlet.function.attributeOrNull
import org.springframework.web.servlet.function.principalOrNull
import org.springframework.web.servlet.function.router
import java.security.KeyFactory
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.time.Duration
import java.util.*
import java.util.function.Consumer


@SpringBootApplication
class LoginServer {

    private val logger = org.slf4j.LoggerFactory.getLogger(LoginServer::class.java)

    @Bean
    fun routes() = router {
        GET("/") { request ->
            val username = request.principalOrNull()?.name
            if (username == null) {
                val uri = request.uriBuilder().path("/login").build()
                ServerResponse.seeOther(uri).build()
            }
            else {
                val page = Page("Sample Auth Server", "You are logged in")
                val homeContent = StaticTemplates().home(username)
                ServerResponse.ok().contentType(MediaType.TEXT_HTML)
                    .body(StaticTemplates().layout(page, homeContent).render())
            }
        }

        GET("/login") { request ->
            val page = Page("Login", "Please enter your username & password")
            val csrfToken = request.attributeOrNull(CsrfToken::class.java.name) as? CsrfToken
            val session = request.session()
            val errorMessage = (session.getAttribute("loginError") as? String) ?: run {
                val maybeException = session.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)
                if (maybeException is Exception) {
                    maybeException.message
                } else {
                    null
                }
            }
            session.removeAttribute("loginError")
            session.removeAttribute(WebAttributes.AUTHENTICATION_EXCEPTION)
            if (csrfToken == null) {
                throw IllegalStateException("No CSRF token found")
            }
            else {
                val loginContent = StaticTemplates().login(csrfToken.token, errorMessage)
                ServerResponse.ok().contentType(MediaType.TEXT_HTML)
                    .body(StaticTemplates().layout(page, loginContent).render())
            }
        }
    }

    val noConsent: ObjectPostProcessor<OAuth2AuthorizationCodeRequestAuthenticationProvider> = object :
        ObjectPostProcessor<OAuth2AuthorizationCodeRequestAuthenticationProvider> {
        override fun <O : OAuth2AuthorizationCodeRequestAuthenticationProvider?> postProcess(
            objectToPostProcess: O?
        ): O? {
            if (objectToPostProcess is OAuth2AuthorizationCodeRequestAuthenticationProvider) {
                objectToPostProcess.setAuthorizationConsentRequired { false }
            }
            return objectToPostProcess
        }
    }

    val longLivedTokenSettings: TokenSettings = TokenSettings.builder()
        .accessTokenTimeToLive(Duration.ofDays(365))
        .build()

    // Spring Security 7.1 rejects any scope at Dynamic Client Registration by default, but MCP
    // clients register for scopes like mcp:tools. Keep the new redirect_uri & jwks_uri hardening
    // and only restore the previous scope behavior.
    val dcrValidator: Consumer<OAuth2ClientRegistrationAuthenticationContext> =
        OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR
            .andThen(OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_JWK_SET_URI_VALIDATOR)
            .andThen(OAuth2ClientRegistrationAuthenticationValidator.SIMPLE_SCOPE_VALIDATOR)

    val longerTTL: ObjectPostProcessor<OAuth2ClientRegistrationAuthenticationProvider> = object :
        ObjectPostProcessor<OAuth2ClientRegistrationAuthenticationProvider> {
        override fun <O : OAuth2ClientRegistrationAuthenticationProvider?> postProcess(
            objectToPostProcess: O?
        ): O? {
            if (objectToPostProcess is OAuth2ClientRegistrationAuthenticationProvider) {
                objectToPostProcess.setRegisteredClientConverter { source ->
                    val registeredClient = OAuth2ClientRegistrationRegisteredClientConverter().convert(source)
                    RegisteredClient.from(registeredClient).tokenSettings(longLivedTokenSettings).build()
                }
            }
            return objectToPostProcess
        }
    }

    // resolves pre-registered & DCR clients from memory, and CIMD clients whose client_id
    // is a URL pointing at a client metadata document
    @Bean
    fun registeredClientRepository(
        @Value($$"${cimd.allow-loopback:false}") allowLoopback: Boolean
    ): RegisteredClientRepository {
        val springClient = RegisteredClient.withId("spring")
            .clientId("spring")
            .clientSecret("{noop}spring")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://127.0.0.1:8081/login/oauth2/code/spring")
            .redirectUri("http://localhost:8081/login/oauth2/code/spring")
            .build()

        val inMemory = InMemoryRegisteredClientRepository(springClient)

        val cimd = ClientIdMetadataDocumentRegisteredClientRepository().apply {
            setClientIdUrlValidator(ClientIdUrlValidator(allowLoopback))
            // native MCP clients redirect to loopback, so those redirect_uris are always allowed
            setMetadataValidator(DefaultClientMetadataValidator(DefaultUrlValidator(true)))
            setRegisteredClientConverter { source ->
                val registeredClient = OAuth2ClientRegistrationRegisteredClientConverter().convert(source)
                RegisteredClient.from(registeredClient).tokenSettings(longLivedTokenSettings).build()
            }
        }

        return DelegatingRegisteredClientRepository(listOf(inMemory, cimd), inMemory)
    }

    @Bean
    fun passwordEncoder(): PasswordEncoder {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder()
    }

    @Bean
    fun userDetailsService(passwordEncoder: PasswordEncoder): UserDetailsService {
        val userBuilder = User.builder().password(passwordEncoder.encode("pw")).roles("USER")

        val james = userBuilder.username("james").build()
        val josh = userBuilder.username("josh").build()
        val rob = userBuilder.username("rob").build()
        val demo = userBuilder.username("demo").build()

        return InMemoryUserDetailsManager(james, josh, rob, demo)
    }

    @Bean
    fun securityFilterChain(http: HttpSecurity): org.springframework.security.web.SecurityFilterChain {
        http
            .authorizeHttpRequests {
                it.requestMatchers("/login", "/webjars/**").permitAll()
                    .anyRequest().authenticated()
            }
            .formLogin {
                it.loginPage("/login")
                    .permitAll()
            }
            .with(mcpAuthorizationServer()
                .cimd(true)
                .dynamicClientRegistrationValidator(dcrValidator)
                .authorizationServer { authServer ->
                // gets the correct ordering for disabling consent
                authServer.addObjectPostProcessor(noConsent)
                authServer.addObjectPostProcessor(longerTTL)
                // no matter what scopes the client asks for, we are ok with it
                authServer.authorizationEndpoint { endpoint ->
                    endpoint.authenticationProviders { providers ->
                        providers.filterIsInstance<OAuth2AuthorizationCodeRequestAuthenticationProvider>()
                            .forEach { provider ->
                                provider.setAuthenticationValidator { }
                            }
                    }
                }
            }, Customizer.withDefaults())

        return http.build()
    }

    /** Without the key, Spring makes a new one at each start, and every token stops working then: on Heroku that's a mistake. */
    @Bean
    fun signingKeyCheck(env: Environment) = ApplicationRunner {
        if (env.containsProperty("DYNO") && !env.containsProperty("jwk.rsa.private-key")) {
            logger.error("JWK_RSA_PRIVATE_KEY isn't set: tokens are signed with a key that lasts until the next restart")
        }
    }

    /**
     * Puts Heroku's request id on each line that a request logs. It's replaced by the next request rather than removed at the end,
     * as Tomcat logs what a handler throws after the filters are done.
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    fun requestId() = Filter { request, response, chain ->
        val id = (request as? HttpServletRequest)?.getHeader("X-Request-ID")
        if (id == null) MDC.remove("request_id") else MDC.put("request_id", id)
        chain.doFilter(request, response)
    }

    @Bean
    @ConditionalOnProperty("jwk.rsa.private-key")
    fun jwkSource(@Value($$"${jwk.rsa.private-key}") privateKeyPem: String): JWKSource<SecurityContext> {
        logger.info("Generating JWK from private key")

        val keyBytes = Base64.getDecoder().decode(
            privateKeyPem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace("\\s".toRegex(), "")
        )
        val keyFactory = KeyFactory.getInstance("RSA")
        val privateKey = keyFactory.generatePrivate(PKCS8EncodedKeySpec(keyBytes)) as RSAPrivateCrtKey
        val publicKey = keyFactory.generatePublic(RSAPublicKeySpec(privateKey.modulus, privateKey.publicExponent)) as RSAPublicKey
        val rsaKey = RSAKey.Builder(publicKey)
            .privateKey(privateKey)
            .keyIDFromThumbprint()
            .build()
        return ImmutableJWKSet(JWKSet(rsaKey))
    }

}

data class Page(val title: String, val description: String)

fun main(args: Array<String>) {
    runApplication<LoginServer>(*args)
}
