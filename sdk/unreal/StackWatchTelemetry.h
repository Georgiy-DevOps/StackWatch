// StackWatch — игровая телеметрия для Unreal Engine 5. Добавьте в модуль игры
// ("HTTP", "Json" в PublicDependencyModuleNames).
//
//  * FStackWatchServer — ТОЛЬКО на выделенном сервере (WITH_SERVER_CODE / IsRunningDedicatedServer).
//    Ключ — из переменной окружения STACKWATCH_GAME_KEY, не из .ini и не из ассетов.
//  * FStackWatchCrashReporter — клиент: при фатальной ошибке пишет отчёт в Saved/StackWatch
//    (сеть в момент краша ненадёжна), при следующем запуске отправляет. Публичный ключ gc_…,
//    только после согласия игрока (SetEnabled(true)).
#pragma once

#include "CoreMinimal.h"

struct FStackWatchRegion { FString Region; int32 Players = 0; int32 PingMsP50 = 0; };
struct FStackWatchStats
{
	int32 Ccu = 0;
	int32 Queue = 0, WaitMsP50 = 0, WaitMsP95 = 0, MatchesStarted = 0;
	TArray<FStackWatchRegion> Regions;
	FString Build;
};

class FStackWatchServer
{
public:
	/** HubUrl — https://monitor.example.com, MonitorId — UUID игрового сервера из панели. */
	bool Init(const FString& HubUrl, const FString& MonitorId);
	/** Вызывайте раз в 15–60 с (например, из FTSTicker). */
	void Send(const FStackWatchStats& Stats);
	/** HMAC-SHA256(key, "v1:<id>:<ts>:<sha256(body)>") — тот же формат, что у агента. */
	static FString Sign(const TArray<uint8>& Key, const FString& MonitorId, const FString& Timestamp, const FTCHARToUTF8& Body);

private:
	FString Hub, Id;
	TArray<uint8> Key;
	int64 LastTs = 0;
};

class FStackWatchCrashReporter
{
public:
	void Init(const FString& HubUrl, const FString& MonitorId, const FString& ClientKey);
	static void SetEnabled(bool bEnabled);
	/** Отправить отчёт, оставшийся от прошлого запуска (вызывать при старте игры). */
	void SendPending();

private:
	FString Hub, Id, Client;
	static void OnSystemError();
};
