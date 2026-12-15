package online.eagleeye.holdagent

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

class ApiException(message: String, val status: Int = 0) : Exception(message)

object ApiClient {
    private fun request(method: String, urlText: String, body: JSONObject?, bearer: String? = null): JSONObject {
        if (!urlText.startsWith("https://")) throw ApiException("Server URL must start with https://", 0)
        val conn = (URL(urlText).openConnection() as HttpURLConnection)
        try {
            conn.requestMethod = method
            conn.connectTimeout = 15000
            conn.readTimeout = 30000
            conn.setRequestProperty("Accept", "application/json")
            if (bearer != null) conn.setRequestProperty("Authorization", "Bearer $bearer")
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.let { s -> BufferedReader(InputStreamReader(s, Charsets.UTF_8)).use { it.readText() } } ?: ""
            if (code !in 200..299) {
                val detail = try { JSONObject(text).optString("detail", text) } catch (e: Exception) { text.ifBlank { "HTTP $code" } }
                throw ApiException(detail, code)
            }
            return if (text.isBlank()) JSONObject() else JSONObject(text)
        } finally { conn.disconnect() }
    }

    fun enroll(baseUrl: String, token: String, deviceId: String, name: String, osVersion: String, agentVersion: String): JSONObject {
        val body = JSONObject().put("token", token).put("device_id", deviceId).put("name", name)
            .put("platform", "android").put("os_version", osVersion).put("agent_version", agentVersion)
        return request("POST", baseUrl.trimEnd('/') + "/api/v1/devices/enroll", body)
    }

    fun fetchPolicy(baseUrl: String, deviceToken: String): AgentPolicy {
        val r = request("GET", baseUrl.trimEnd('/') + "/api/v1/devices/me/policy", null, deviceToken)
        return AgentPolicy.fromServer(r.optJSONObject("policy") ?: JSONObject(), r.optInt("version", 1))
    }

    fun uploadReport(baseUrl: String, deviceToken: String, report: JSONObject): JSONObject =
        request("POST", baseUrl.trimEnd('/') + "/api/v1/devices/me/reports", report, deviceToken)
}
