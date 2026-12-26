package com.minkproxy.custom.client

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI

data class HttpRequestSpec(
    val method: String,
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    val body: ByteArray? = null,
)

class HttpResponseData(
    val statusCode: Int,
    val headers: Map<String, String>,
    val bodyBytes: ByteArray,
) {
    fun header(name: String): String? {
        headers[name]?.let { return it }
        return headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
    }

    fun bodyText(): String = bodyBytes.toString(Charsets.UTF_8)
}

interface HttpTransport {
    fun execute(request: HttpRequestSpec): HttpResponseData
}

/**
 * Zero-dependency JVM / Android [HttpURLConnection] transport.
 */
class JvmHttpTransport(
    private val connectTimeoutMs: Int = 15_000,
    private val readTimeoutMs: Int = 25_000,
) : HttpTransport {
    override fun execute(request: HttpRequestSpec): HttpResponseData {
        val connection = try {
            (URI(request.url).toURL().openConnection() as HttpURLConnection)
        } catch (cause: Exception) {
            throw ControlPlaneException.NetworkError("Failed to open HTTP connection to ${request.url}", cause)
        }

        return try {
            connection.requestMethod = request.method
            connection.connectTimeout = connectTimeoutMs
            connection.readTimeout = readTimeoutMs
            connection.instanceFollowRedirects = true
            connection.useCaches = false

            for ((key, value) in request.headers) {
                connection.setRequestProperty(key, value)
            }

            if (request.body != null) {
                connection.doOutput = true
                connection.outputStream.use { output ->
                    output.write(request.body)
                    output.flush()
                }
            }

            val statusCode = connection.responseCode
            val responseHeaders = linkedMapOf<String, String>()
            for ((headerName, values) in connection.headerFields) {
                if (!headerName.isNullOrBlank() && !values.isNullOrEmpty()) {
                    responseHeaders[headerName] = values.joinToString(", ")
                }
            }

            val stream: InputStream? = if (statusCode in 200..399) {
                connection.inputStream
            } else {
                connection.errorStream
            }
            val bytes = if (stream != null) {
                stream.use { readAllBytesCompat(it) }
            } else {
                ByteArray(0)
            }

            HttpResponseData(
                statusCode = statusCode,
                headers = responseHeaders,
                bodyBytes = bytes,
            )
        } catch (cause: IOException) {
            throw ControlPlaneException.NetworkError("HTTP ${request.method} ${request.url} failed: ${cause.message}", cause)
        } finally {
            connection.disconnect()
        }
    }

    private fun readAllBytesCompat(input: InputStream): ByteArray {
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        while (true) {
            val read = input.read(chunk)
            if (read <= 0) break
            buffer.write(chunk, 0, read)
        }
        return buffer.toByteArray()
    }
}
