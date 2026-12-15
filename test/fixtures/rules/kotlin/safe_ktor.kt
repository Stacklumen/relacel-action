package com.example.fixtures

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.http.ContentType
import io.ktor.http.Cookie
import io.ktor.http.encodeURLPathPart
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
import java.net.URI

data class DatabaseConfig(val url: String, val user: String, val password: String)

val reportsDb = DatabaseConfig(url = "jdbc:postgresql://db/reports", user = "reports", password = System.getenv("REPORTS_DB_PASSWORD"))

private val allowedHosts = setOf("api.example.com")

fun Application.module(http: HttpClient) {
    install(CORS) {
        allowHost("app.example.com", schemes = listOf("https"))
        allowCredentials = true
    }

    routing {
        get("/hello") {
            val name = call.request.queryParameters["name"]
            call.respondText("Hello $name", ContentType.Text.Plain)
        }

        get("/bio") {
            val bio = call.parameters["bio"] ?: ""
            call.respondHtml {
                body {
                    div { +bio }
                    div { unsafe { +"<hr>" } }
                }
            }
        }

        get("/download/{name}") {
            call.respondFile(File("/srv/uploads"), File(call.parameters["name"]!!).name)
        }

        get("/proxy") {
            val target = call.request.queryParameters["url"]!!
            val uri = URI(target)
            if (uri.host !in allowedHosts) {
                call.respondText("host not allowed")
                return@get
            }
            val upstream = http.get(uri.toString())
            val item = http.get("https://api.example.com/items/" + call.parameters["id"]!!.encodeURLPathPart())
            call.respondText(upstream.status.toString() + item.status.toString())
        }

        get("/continue") {
            call.respondRedirect("/account/" + call.parameters["section"])
        }

        post("/login") {
            val form = call.receiveParameters()
            val user = form["user"] ?: ""
            call.response.cookies.append(Cookie("session_id", user, secure = true, httpOnly = true))
            call.response.cookies.append(Cookie("theme", "dark"))
            call.respondText("ok")
        }
    }
}

val trustedClient: OkHttpClient = OkHttpClient.Builder().build()
