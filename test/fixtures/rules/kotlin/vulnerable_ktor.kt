package com.example.fixtures

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.http.ContentType
import io.ktor.http.Cookie
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.html.respondHtml
import io.ktor.server.plugins.cors.routing.CORS
import io.ktor.server.request.receiveParameters
import io.ktor.server.response.respondFile
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.html.body
import kotlinx.html.div
import kotlinx.html.unsafe
import okhttp3.OkHttpClient
import java.io.File

data class DatabaseConfig(val url: String, val user: String, val password: String)

// ruleid: relacel.kotlin.hardcoded-credentials.assigned-secret
val reportsDb = DatabaseConfig(url = "jdbc:postgresql://db/reports", user = "reports", password = "Sup3rS3cret-value")

fun Application.module(http: HttpClient) {
    // ruleid: relacel.kotlin.cors-misconfiguration.any-origin-credentials
    install(CORS) {
        anyHost()
        allowCredentials = true
    }

    routing {
        get("/hello") {
            val name = call.request.queryParameters["name"]
            // ruleid: relacel.kotlin.xss.response-from-request
            call.respondText("<h1>Hello $name</h1>", ContentType.Text.Html)
        }

        get("/bio") {
            val bio = call.parameters["bio"] ?: ""
            call.respondHtml {
                body {
                    div {
                        // ruleid: relacel.kotlin.xss.kotlinx-html-unsafe
                        unsafe { +bio }
                    }
                }
            }
        }

        get("/download/{name}") {
            // ruleid: relacel.kotlin.path-traversal.request-file-path
            call.respondFile(File("/srv/uploads"), call.parameters["name"]!!)
        }

        get("/proxy") {
            val target = call.request.queryParameters["url"]!!
            // ruleid: relacel.kotlin.ssrf.request-url
            val upstream = http.get(target)
            call.respondText(upstream.status.toString())
        }

        get("/continue") {
            // ruleid: relacel.kotlin.open-redirect.redirect-to-request
            call.respondRedirect(call.request.queryParameters["returnTo"] ?: "/")
        }

        post("/login") {
            val form = call.receiveParameters()
            val user = form["user"] ?: ""
            // ruleid: relacel.kotlin.insecure-cookie.flags-missing
            call.response.cookies.append(Cookie("session_id", user, httpOnly = true))
            call.respondText("ok")
        }
    }
}

// ruleid: relacel.kotlin.tls-verification-disabled.trust-all
val insecureClient: OkHttpClient = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()
