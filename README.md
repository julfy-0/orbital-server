# Orbital: сервер на Cloudflare Workers + D1

API: `POST /auth/register`, `POST /auth/login`, `POST /auth/google`, `POST /auth/logout`, `GET /me`, `GET /health`.
Пароли хранятся как PBKDF2-SHA256 (100k итераций, соль на пользователя). Токены сессий — случайные 256 бит,
в базе лежит только их SHA-256, срок жизни 30 дней. Вход по номеру ограничен: 5 попыток на номер и 30 на IP за 15 минут.

## Развёртывание

```bash
cd orbital-server
npm install
npx wrangler login
npx wrangler d1 create orbital          # вставь database_id в wrangler.toml
# в wrangler.toml впиши GOOGLE_WEB_CLIENT_ID
npm run db:remote                       # применить миграцию к боевой базе
npm run deploy                          # выдаст адрес https://orbital-api.<сабдомен>.workers.dev
curl https://orbital-api.<сабдомен>.workers.dev/health
```

Локально: `npm run db:local && npm run dev` (порт 8787; с телефона по USB: `adb reverse tcp:8787 tcp:8787`,
в `API_URL` тогда `http://localhost:8787` и нужен `android:usesCleartextTraffic="true"` на время отладки).

Свой домен: Cloudflare → Workers & Pages → orbital-api → Settings → Domains & Routes.

## Клиент (Android)

1. Файл `client/Auth.kt` замени в `app/src/main/java/dev/julfy/orbital/Auth.kt`, впиши `API_URL` и `GOOGLE_WEB_CLIENT_ID`.
2. В `app/build.gradle.kts` удали четыре строки: `platform(...supabase...bom...)`, `auth-kt` и `ktor-client-okhttp`.
   Зависимости `androidx.credentials` и `googleid` оставь.
3. В `AndroidManifest.xml` добавь `<uses-permission android:name="android.permission.INTERNET" />`, если его ещё нет.
4. В `MainActivity.kt` удали `import io.github.jan.supabase.auth.auth` и замени кнопку выхода:
   `scope.launch { supabase.auth.signOut() }` → `scope.launch { Session.signOut() }`.

## Google

В Google Cloud → APIs & Services → Credentials нужны два OAuth Client ID:
- **Web application** — его ID идёт и в `wrangler.toml`, и в `Auth.kt` (сервер проверяет `aud` по нему);
- **Android** — пакет `dev.julfy.orbital` и SHA-1 из `gradle signingReport` (для релиза добавь ещё SHA-1 ключа подписи).
Если SHA-1 не совпадёт, окно Google вернёт ошибку «No credentials available».

## Что не сделано

Подтверждения номера по SMS нет: любой может зарегистрироваться на чужой номер. Для публикации нужен SMS-провайдер
(Twilio Verify и т.п.) и эндпоинт с кодом.
