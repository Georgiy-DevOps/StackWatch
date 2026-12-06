#include "StackWatchTelemetry.h"
#include "HttpModule.h"
#include "Interfaces/IHttpRequest.h"
#include "Interfaces/IHttpResponse.h"
#include "Misc/CoreDelegates.h"
#include "Misc/FileHelper.h"
#include "Misc/Paths.h"
#include "Misc/Guid.h"
#include "HAL/PlatformMisc.h"
#include "Dom/JsonObject.h"
#include "Serialization/JsonWriter.h"
#include "Serialization/JsonSerializer.h"
#include "Internationalization/Regex.h"

namespace
{
	FString Hex(const uint8* Data, int32 Len) { return BytesToHex(Data, Len).ToLower(); }

	TArray<uint8> Sha256(const uint8* Data, int32 Len)
	{
		FSHA256Signature Sig;
		FPlatformMisc::GetSHA256Signature(Data, Len, Sig);
		return TArray<uint8>(Sig.Signature, 32);
	}

	// HMAC-SHA256 по RFC 2104 поверх SHA-256 движка: без OpenSSL в зависимостях модуля
	TArray<uint8> HmacSha256(const TArray<uint8>& Key, const uint8* Msg, int32 Len)
	{
		uint8 K[64] = { 0 };
		if (Key.Num() > 64) { const TArray<uint8> H = Sha256(Key.GetData(), Key.Num()); FMemory::Memcpy(K, H.GetData(), 32); }
		else FMemory::Memcpy(K, Key.GetData(), Key.Num());
		TArray<uint8> Inner, Outer;
		Inner.SetNumUninitialized(64 + Len); Outer.SetNumUninitialized(64 + 32);
		for (int32 i = 0; i < 64; ++i) { Inner[i] = K[i] ^ 0x36; Outer[i] = K[i] ^ 0x5c; }
		FMemory::Memcpy(Inner.GetData() + 64, Msg, Len);
		const TArray<uint8> IH = Sha256(Inner.GetData(), Inner.Num());
		FMemory::Memcpy(Outer.GetData() + 64, IH.GetData(), 32);
		return Sha256(Outer.GetData(), Outer.Num());
	}

	// Только https (http — лишь для localhost при разработке)
	bool NormalizeHub(const FString& In, FString& Out)
	{
		const bool bLocal = In.StartsWith(TEXT("http://127.0.0.1")) || In.StartsWith(TEXT("http://localhost"));
		if (!In.StartsWith(TEXT("https://")) && !bLocal) return false;
		Out = In; Out.RemoveFromEnd(TEXT("/"));
		return !Out.Contains(TEXT("@"));
	}

	bool IsId(const FString& Id) { FGuid G; return Id.Len() == 36 && FGuid::ParseExact(Id, EGuidFormats::DigitsWithHyphens, G); }

	FString Scrub(FString S)
	{
		const FRegexPattern Paths(TEXT("([A-Za-z]:\\\\Users\\\\|/home/|/Users/)[^\\\\/\\s]+"));
		FRegexMatcher M(Paths, S);
		TArray<TPair<int32, int32>> Spans;
		while (M.FindNext()) Spans.Add({ M.GetCaptureGroupEnding(1), M.GetMatchEnding() });
		for (int32 i = Spans.Num() - 1; i >= 0; --i) S = S.Left(Spans[i].Key) + TEXT("<user>") + S.Mid(Spans[i].Value);
		return S.Left(8000);
	}

	FString PendingPath() { return FPaths::Combine(FPaths::ProjectSavedDir(), TEXT("StackWatch"), TEXT("pending-crash.json")); }
	bool GCrashEnabled = false;
}

bool FStackWatchServer::Init(const FString& HubUrl, const FString& MonitorId)
{
	if (!IsRunningDedicatedServer())
	{
		// Клиент не должен знать серверный ключ
		UE_LOG(LogTemp, Warning, TEXT("StackWatch: FStackWatchServer работает только на выделенном сервере."));
		return false;
	}
	const FString KeyHex = FPlatformMisc::GetEnvironmentVariable(TEXT("STACKWATCH_GAME_KEY"));
	if (KeyHex.Len() != 64 || !IsId(MonitorId) || !NormalizeHub(HubUrl, Hub)) { UE_LOG(LogTemp, Error, TEXT("StackWatch: проверьте HubUrl (https), MonitorId и STACKWATCH_GAME_KEY.")); return false; }
	Key.SetNumUninitialized(32);
	HexToBytes(KeyHex, Key.GetData());
	Id = MonitorId;
	return true;
}

FString FStackWatchServer::Sign(const TArray<uint8>& InKey, const FString& MonitorId, const FString& Timestamp, const FTCHARToUTF8& Body)
{
	const TArray<uint8> BodyHash = Sha256(reinterpret_cast<const uint8*>(Body.Get()), Body.Length());
	const FString Payload = FString::Printf(TEXT("v1:%s:%s:%s"), *MonitorId, *Timestamp, *Hex(BodyHash.GetData(), 32));
	const FTCHARToUTF8 P(*Payload);
	const TArray<uint8> Mac = HmacSha256(InKey, reinterpret_cast<const uint8*>(P.Get()), P.Length());
	return Hex(Mac.GetData(), 32);
}

void FStackWatchServer::Send(const FStackWatchStats& Stats)
{
	if (Key.Num() != 32) return;
	const TSharedRef<FJsonObject> Root = MakeShared<FJsonObject>();
	Root->SetNumberField(TEXT("ccu"), Stats.Ccu);
	const TSharedRef<FJsonObject> Mm = MakeShared<FJsonObject>();
	Mm->SetNumberField(TEXT("queue"), Stats.Queue); Mm->SetNumberField(TEXT("wait_ms_p50"), Stats.WaitMsP50);
	Mm->SetNumberField(TEXT("wait_ms_p95"), Stats.WaitMsP95); Mm->SetNumberField(TEXT("matches_started"), Stats.MatchesStarted);
	Root->SetObjectField(TEXT("matchmaking"), Mm);
	TArray<TSharedPtr<FJsonValue>> Regions;
	for (const FStackWatchRegion& R : Stats.Regions)
	{
		const TSharedRef<FJsonObject> O = MakeShared<FJsonObject>();
		O->SetStringField(TEXT("region"), R.Region); O->SetNumberField(TEXT("players"), R.Players); O->SetNumberField(TEXT("ping_ms_p50"), R.PingMsP50);
		Regions.Add(MakeShared<FJsonValueObject>(O));
	}
	Root->SetArrayField(TEXT("regions"), Regions);
	Root->SetStringField(TEXT("build"), Stats.Build);
	FString Json;
	const TSharedRef<TJsonWriter<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>> W = TJsonWriterFactory<TCHAR, TCondensedJsonPrintPolicy<TCHAR>>::Create(&Json);
	FJsonSerializer::Serialize(Root, W);

	// Строго растущее время: хаб отбрасывает повторы
	LastTs = FMath::Max(FDateTime::UtcNow().ToUnixTimestamp() * 1000 + FDateTime::UtcNow().GetMillisecond(), LastTs + 1);
	const FString Ts = FString::Printf(TEXT("%lld"), LastTs);
	const FTCHARToUTF8 Body(*Json);

	const TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Req = FHttpModule::Get().CreateRequest();
	Req->SetURL(FString::Printf(TEXT("%s/api/game/%s/stats"), *Hub, *Id));
	Req->SetVerb(TEXT("POST"));
	Req->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
	Req->SetHeader(TEXT("X-StackWatch-Timestamp"), Ts);
	Req->SetHeader(TEXT("X-StackWatch-Signature"), Sign(Key, Id, Ts, Body));
	Req->SetContent(TArray<uint8>(reinterpret_cast<const uint8*>(Body.Get()), Body.Length()));
	Req->SetTimeout(10.f);
	Req->ProcessRequest();
}

void FStackWatchCrashReporter::Init(const FString& HubUrl, const FString& MonitorId, const FString& ClientKey)
{
	if (!NormalizeHub(HubUrl, Hub) || !IsId(MonitorId) || !ClientKey.StartsWith(TEXT("gc_"))) return;
	Id = MonitorId; Client = ClientKey;
	FCoreDelegates::OnHandleSystemError.AddStatic(&FStackWatchCrashReporter::OnSystemError);
}

void FStackWatchCrashReporter::SetEnabled(bool bEnabled) { GCrashEnabled = bEnabled; }

// В момент краша — только запись файла: ни сети, ни тяжёлых аллокаций
void FStackWatchCrashReporter::OnSystemError()
{
	if (!GCrashEnabled) return;
	const TSharedRef<FJsonObject> O = MakeShared<FJsonObject>();
	O->SetStringField(TEXT("type"), TEXT("SystemError"));
	O->SetStringField(TEXT("message"), Scrub(GErrorHist));
	O->SetStringField(TEXT("stack"), Scrub(GErrorHist));
	O->SetStringField(TEXT("platform"), PLATFORM_WINDOWS ? TEXT("windows") : PLATFORM_LINUX ? TEXT("linux") : PLATFORM_MAC ? TEXT("macos") : PLATFORM_ANDROID ? TEXT("android") : PLATFORM_IOS ? TEXT("ios") : TEXT("other"));
	O->SetStringField(TEXT("version"), FApp::GetBuildVersion());
	O->SetStringField(TEXT("engine"), TEXT("unreal"));
	FString Json;
	FJsonSerializer::Serialize(O, TJsonWriterFactory<>::Create(&Json));
	FFileHelper::SaveStringToFile(Json, *PendingPath());
}

void FStackWatchCrashReporter::SendPending()
{
	FString Json;
	if (!GCrashEnabled || Id.IsEmpty() || !FFileHelper::LoadFileToString(Json, *PendingPath())) return;
	IFileManager::Get().Delete(*PendingPath());
	const FTCHARToUTF8 Body(*Json.Left(16000));
	const TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Req = FHttpModule::Get().CreateRequest();
	Req->SetURL(FString::Printf(TEXT("%s/api/game/%s/crash"), *Hub, *Id));
	Req->SetVerb(TEXT("POST"));
	Req->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
	Req->SetHeader(TEXT("X-StackWatch-Client-Key"), Client);
	Req->SetContent(TArray<uint8>(reinterpret_cast<const uint8*>(Body.Get()), Body.Length()));
	Req->SetTimeout(10.f);
	Req->ProcessRequest();
}
