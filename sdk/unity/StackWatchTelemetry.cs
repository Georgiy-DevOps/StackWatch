// StackWatch — игровая телеметрия для Unity (2021.3+). Один файл, без зависимостей.
//
// Два компонента с разным уровнем доверия:
//  * StackWatchServer — ТОЛЬКО для выделенного сервера (UNITY_SERVER). Шлёт CCU, матчмейкинг и
//    регионы, подписывая пакеты HMAC-SHA256 серверным ключом. Ключ читается из переменной
//    окружения STACKWATCH_GAME_KEY и никогда не сериализуется в сцену/ассеты: всё, что лежит
//    в билде, считайте публичным.
//  * StackWatchCrashReporter — для клиента. Шлёт только необработанные исключения с ПУБЛИЧНЫМ
//    клиентским ключом (это идентификатор, а не секрет). Выключен, пока игра не выставит
//    Enabled = true (после согласия игрока — GDPR). Личные данные режутся и тут, и на хабе.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using UnityEngine;
using UnityEngine.Networking;

namespace StackWatch
{
    [Serializable] public class RegionStat { public string region; public int players; public int ping_ms_p50; }
    [Serializable] public class MatchmakingStat { public int queue; public int wait_ms_p50; public int wait_ms_p95; public int matches_started; }
    [Serializable] public class ServerStats { public int ccu; public MatchmakingStat matchmaking = new MatchmakingStat(); public List<RegionStat> regions = new List<RegionStat>(); public string build; }
    [Serializable] class CrashReport { public string type; public string message; public string stack; public string platform; public string version; public string engine = "unity"; }

    static class Guard
    {
        // Только https: подпись защищает целостность, но не скрывает данные на маршруте
        public static string HubUrl(string url)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) throw new ArgumentException("StackWatch: некорректный адрес хаба");
            var local = u.Host == "127.0.0.1" || u.Host == "localhost";
            if (u.Scheme != "https" && !(local && u.Scheme == "http")) throw new ArgumentException("StackWatch: адрес хаба должен быть https://");
            return u.GetLeftPart(UriPartial.Authority);
        }
        public static bool IsId(string id) => Guid.TryParse(id, out _) && id.Length == 36;
    }

    public class StackWatchServer : MonoBehaviour
    {
        [Tooltip("https://monitor.example.com")] public string hubUrl;
        [Tooltip("UUID игрового сервера из панели")] public string monitorId;
        [Range(10, 300)] public int intervalSeconds = 30;
        /// <summary>Игра заполняет статистику: онлайн, матчмейкинг, регионы (агрегаты, без IP игроков).</summary>
        public Func<ServerStats> Collect;

        byte[] key; long lastTs;

        void Start()
        {
#if !UNITY_SERVER && !UNITY_EDITOR
            // Клиентский билд не должен знать серверный ключ — компонент отключается
            Debug.LogWarning("StackWatchServer работает только в сборке выделенного сервера.");
            enabled = false; return;
#else
            var hex = Environment.GetEnvironmentVariable("STACKWATCH_GAME_KEY") ?? "";
            if (hex.Length != 64 || !Guard.IsId(monitorId)) { Debug.LogError("StackWatch: задайте monitorId и STACKWATCH_GAME_KEY (64 hex)."); enabled = false; return; }
            key = new byte[32];
            for (int i = 0; i < 32; i++) key[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            hubUrl = Guard.HubUrl(hubUrl);
            StartCoroutine(Loop());
#endif
        }

        IEnumerator Loop()
        {
            var wait = new WaitForSecondsRealtime(intervalSeconds);
            while (enabled)
            {
                var stats = Collect?.Invoke();
                if (stats != null) yield return Send(stats);
                yield return wait;
            }
        }

        // Подпись совпадает с агентом: HMAC-SHA256(key, "v1:<id>:<ts>:<sha256(body) hex>")
        public static string Sign(byte[] key, string id, string ts, byte[] body)
        {
            using var sha = SHA256.Create();
            var payload = $"v1:{id}:{ts}:{Hex(sha.ComputeHash(body))}";
            using var hmac = new HMACSHA256(key);
            return Hex(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload)));
        }
        static string Hex(byte[] b) { var sb = new StringBuilder(b.Length * 2); foreach (var x in b) sb.Append(x.ToString("x2")); return sb.ToString(); }

        IEnumerator Send(ServerStats stats)
        {
            var body = Encoding.UTF8.GetBytes(JsonUtility.ToJson(stats));
            // Строго растущее время: хаб отбрасывает повторы (replay)
            lastTs = Math.Max(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), lastTs + 1);
            var ts = lastTs.ToString();
            using var req = new UnityWebRequest($"{hubUrl}/api/game/{monitorId}/stats", "POST") { uploadHandler = new UploadHandlerRaw(body), downloadHandler = new DownloadHandlerBuffer(), timeout = 10, redirectLimit = 0 };
            req.SetRequestHeader("Content-Type", "application/json");
            req.SetRequestHeader("X-StackWatch-Timestamp", ts);
            req.SetRequestHeader("X-StackWatch-Signature", Sign(key, monitorId, ts, body));
            yield return req.SendWebRequest();
            if (req.result != UnityWebRequest.Result.Success) Debug.LogWarning($"StackWatch: {req.responseCode} {req.error}");
        }
    }

    public class StackWatchCrashReporter : MonoBehaviour
    {
        public string hubUrl;
        public string monitorId;
        [Tooltip("Публичный клиентский ключ gc_… (не секрет)")] public string clientKey;
        /// <summary>Включайте только после согласия игрока на отправку отчётов.</summary>
        public static bool Enabled;
        const int MaxPerSession = 5;

        readonly Queue<CrashReport> queue = new Queue<CrashReport>();
        readonly HashSet<string> seen = new HashSet<string>();
        int sent;

        void OnEnable()
        {
            if (!Guard.IsId(monitorId) || string.IsNullOrEmpty(clientKey)) { enabled = false; return; }
            hubUrl = Guard.HubUrl(hubUrl);
            Application.logMessageReceivedThreaded += OnLog;
        }
        void OnDisable() => Application.logMessageReceivedThreaded -= OnLog;

        // Вызывается с любого потока: только складываем в очередь, сеть — в Update на главном
        void OnLog(string message, string stack, LogType type)
        {
            if (type != LogType.Exception || !Enabled) return;
            var head = message.Length > 120 ? message.Substring(0, 120) : message;
            lock (queue)
            {
                if (sent + queue.Count >= MaxPerSession || !seen.Add(head)) return;
                var colon = message.IndexOf(':');
                queue.Enqueue(new CrashReport
                {
                    type = colon > 0 ? message.Substring(0, Math.Min(colon, 128)) : "Exception",
                    message = Scrub(message), stack = Scrub(stack), version = Application.version,
                    platform = Application.platform switch
                    {
                        RuntimePlatform.WindowsPlayer => "windows", RuntimePlatform.LinuxPlayer => "linux", RuntimePlatform.OSXPlayer => "macos",
                        RuntimePlatform.Android => "android", RuntimePlatform.IPhonePlayer => "ios", RuntimePlatform.WebGLPlayer => "webgl", _ => "other"
                    }
                });
            }
        }

        // Первичная чистка на клиенте; хаб чистит повторно (клиенту не доверяем)
        static string Scrub(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            s = System.Text.RegularExpressions.Regex.Replace(s, @"([A-Za-z]:\\Users\\)[^\\\s]+", "$1<user>");
            s = System.Text.RegularExpressions.Regex.Replace(s, @"(/(?:home|Users)/)[^/\s]+", "$1<user>");
            s = System.Text.RegularExpressions.Regex.Replace(s, @"[\w.+-]+@[\w-]+\.[\w.-]+", "<email>");
            return s.Length > 8000 ? s.Substring(0, 8000) : s;
        }

        void Update()
        {
            CrashReport next = null;
            lock (queue) if (queue.Count > 0) { next = queue.Dequeue(); sent++; }
            if (next != null) StartCoroutine(Post(next));
        }

        IEnumerator Post(CrashReport report)
        {
            var body = Encoding.UTF8.GetBytes(JsonUtility.ToJson(report));
            using var req = new UnityWebRequest($"{hubUrl}/api/game/{monitorId}/crash", "POST") { uploadHandler = new UploadHandlerRaw(body), downloadHandler = new DownloadHandlerBuffer(), timeout = 10, redirectLimit = 0 };
            req.SetRequestHeader("Content-Type", "application/json");
            req.SetRequestHeader("X-StackWatch-Client-Key", clientKey);
            yield return req.SendWebRequest();
        }
    }
}
