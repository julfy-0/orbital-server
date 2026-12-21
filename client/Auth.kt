package dev.julfy.orbital

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

// адрес Worker'а после `wrangler deploy` (или свой домен)
private const val API_URL = "https://orbital-api.ТВОЙ_САБДОМЕН.workers.dev"
private const val GOOGLE_WEB_CLIENT_ID = "ТВОЙ_ID.apps.googleusercontent.com"

class ApiException(val code: Int, message: String) : IOException(message)

enum class AuthStatus { Loading, SignedOut, SignedIn }

object Session {
    private lateinit var prefs: android.content.SharedPreferences
    private var started = false
    private val _status = MutableStateFlow(AuthStatus.Loading)
    val status: StateFlow<AuthStatus> = _status

    private var token: String?
        get() = prefs.getString("token", null)
        set(v) { prefs.edit().apply { if (v == null) remove("token") else putString("token", v) }.apply() }

    /** Вызывается один раз; проверяет сохранённый токен на сервере. */
    suspend fun start(context: Context) {
        if (started) return
        started = true
        prefs = context.applicationContext.getSharedPreferences("session", Context.MODE_PRIVATE)
        if (token == null) { _status.value = AuthStatus.SignedOut; return }
        // без сети остаёмся авторизованными, выкидываем только если сервер ответил 401
        _status.value = AuthStatus.SignedIn
        try {
            call("GET", "/me", null, token)
        } catch (e: ApiException) {
            if (e.code == 401) signOutLocal()
        } catch (_: IOException) {
        }
    }

    private fun signOutLocal() { token = null; _status.value = AuthStatus.SignedOut }

    suspend fun login(phone: String, password: String) = accept(
        call("POST", "/auth/login", JSONObject().put("phone", phone).put("password", password)))

    suspend fun register(phone: String, password: String) = accept(
        call("POST", "/auth/register", JSONObject().put("phone", phone).put("password", password)))

    suspend fun google(context: Context) {
        val rawNonce = UUID.randomUUID().toString()
        val hashed = java.security.MessageDigest.getInstance("SHA-256").digest(rawNonce.toByteArray())
            .joinToString("") { "%02x".format(it) }
        val option = GetSignInWithGoogleOption.Builder(GOOGLE_WEB_CLIENT_ID).setNonce(hashed).build()
        val request = GetCredentialRequest.Builder().addCredentialOption(option).build()
        val result = CredentialManager.create(context).getCredential(context, request)
        val idToken = GoogleIdTokenCredential.createFrom(result.credential.data).idToken
        accept(call("POST", "/auth/google", JSONObject().put("idToken", idToken).put("nonce", rawNonce)))
    }

    suspend fun signOut() {
        val t = token
        signOutLocal()
        if (t != null) try { call("POST", "/auth/logout", JSONObject(), t) } catch (_: Exception) {}
    }

    private fun accept(res: JSONObject) {
        token = res.getString("token")
        _status.value = AuthStatus.SignedIn
    }

    private suspend fun call(method: String, path: String, body: JSONObject?, bearer: String? = null): JSONObject =
        withContext(Dispatchers.IO) {
            val conn = URL(API_URL + path).openConnection() as HttpURLConnection
            try {
                conn.requestMethod = method
                conn.connectTimeout = 10_000
                conn.readTimeout = 15_000
                if (bearer != null) conn.setRequestProperty("authorization", "Bearer $bearer")
                if (body != null) {
                    conn.doOutput = true
                    conn.setRequestProperty("content-type", "application/json")
                    conn.outputStream.use { it.write(body.toString().toByteArray()) }
                }
                val code = conn.responseCode
                val text = (if (code in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
                val json = try { JSONObject(text) } catch (_: Exception) { JSONObject() }
                if (code !in 200..299) throw ApiException(code, json.optString("error", "Ошибка $code"))
                json
            } finally {
                conn.disconnect()
            }
        }
}

@Composable
fun AuthGate(content: @Composable () -> Unit) {
    val context = LocalContext.current
    LaunchedEffect(Unit) { Session.start(context) }
    val status by Session.status.collectAsState()
    when (status) {
        AuthStatus.Loading -> Surface(Modifier.fillMaxSize()) {
            Box(contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        }
        AuthStatus.SignedOut -> AuthScreen()
        AuthStatus.SignedIn -> content()
    }
}

@Composable
private fun AuthScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var number by remember { mutableStateOf("+380") }
    var pass by remember { mutableStateOf("") }
    var register by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun run(action: suspend () -> Unit) {
        scope.launch {
            busy = true
            error = null
            try {
                action()
            } catch (e: CancellationException) {
                throw e
            } catch (e: androidx.credentials.exceptions.GetCredentialCancellationException) {
                // пользователь закрыл окно Google
            } catch (e: ApiException) {
                error = e.message
            } catch (e: IOException) {
                error = "Нет связи с сервером"
            } catch (e: Exception) {
                error = e.message?.lineSequence()?.first() ?: "Ошибка входа"
            } finally {
                busy = false
            }
        }
    }

    val cleanNumber = "+" + number.filter { it.isDigit() }
    val valid = cleanNumber.length in 9..16 && pass.length >= 8

    Surface(Modifier.fillMaxSize()) {
        Column(
            Modifier.systemBarsPadding().imePadding().padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text("Orbital", style = MaterialTheme.typography.displaySmall)
            OutlinedTextField(number, { number = it }, Modifier.fillMaxWidth(),
                label = { Text("Номер телефона") }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone))
            OutlinedTextField(pass, { pass = it }, Modifier.fillMaxWidth(),
                label = { Text("Пароль (от 8 символов)") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Button(
                onClick = {
                    run {
                        if (register) Session.register(cleanNumber, pass) else Session.login(cleanNumber, pass)
                    }
                },
                modifier = Modifier.fillMaxWidth(), enabled = valid && !busy
            ) { Text(if (register) "Зарегистрироваться" else "Войти") }
            OutlinedButton({ run { Session.google(context) } }, Modifier.fillMaxWidth(), enabled = !busy) {
                Text("Войти через Google")
            }
            TextButton({ register = !register; error = null }, enabled = !busy) {
                Text(if (register) "Уже есть аккаунт" else "Создать аккаунт")
            }
        }
    }
}
