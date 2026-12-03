/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "timeserviceclient_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include <fuzzer/FuzzedDataProvider.h>

#include "itimer_info.h"
#include "time_service_client.h"

using namespace OHOS::MiscServices;

namespace OHOS {
constexpr size_t MIN_FUZZ_SIZE = 1;
constexpr size_t MAX_STRING_LENGTH = 64;
constexpr size_t MAX_COLLECTION_SIZE = 16;
constexpr int MAX_TIMER_TYPE = 0x1F;
constexpr uint64_t MAX_INTERVAL_MS = 24 * 60 * 60 * 1000;

class FuzzTimerInfo final : public ITimerInfo {
public:
    FuzzTimerInfo() = default;
    ~FuzzTimerInfo() override = default;

    void SetType(const int &type) override
    {
        this->type = type;
    }

    void SetRepeat(bool repeat) override
    {
        this->repeat = repeat;
    }

    void SetInterval(const uint64_t &interval) override
    {
        this->interval = interval;
    }

    void SetWantAgent(std::shared_ptr<OHOS::AbilityRuntime::WantAgent::WantAgent> wantAgent) override
    {
        this->wantAgent = wantAgent;
    }

    void OnTrigger() override
    {}
};

std::string ConsumeName(FuzzedDataProvider &provider)
{
    return provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
}

std::shared_ptr<FuzzTimerInfo> ConsumeTimerInfo(FuzzedDataProvider &provider)
{
    auto timerInfo = std::make_shared<FuzzTimerInfo>();
    timerInfo->SetType(provider.ConsumeIntegralInRange<int>(0, MAX_TIMER_TYPE));
    timerInfo->SetRepeat(provider.ConsumeBool());
    timerInfo->SetDisposable(provider.ConsumeBool());
    timerInfo->SetAutoRestore(provider.ConsumeBool());
    timerInfo->SetInterval(provider.ConsumeIntegralInRange<uint64_t>(0, MAX_INTERVAL_MS));
    timerInfo->SetName(ConsumeName(provider));
    timerInfo->SetWantAgent(nullptr);
    return timerInfo;
}

std::set<int> ConsumePidSet(FuzzedDataProvider &provider)
{
    std::set<int> pidList;
    size_t count = provider.ConsumeIntegralInRange<size_t>(0, MAX_COLLECTION_SIZE);
    for (size_t i = 0; i < count; ++i) {
        pidList.insert(provider.ConsumeIntegral<int>());
    }
    return pidList;
}

std::unordered_set<std::string> ConsumeNameSet(FuzzedDataProvider &provider)
{
    std::unordered_set<std::string> names;
    size_t count = provider.ConsumeIntegralInRange<size_t>(0, MAX_COLLECTION_SIZE);
    for (size_t i = 0; i < count; ++i) {
        names.insert(ConsumeName(provider));
    }
    return names;
}

std::unordered_map<std::string, uint32_t> ConsumePolicyMap(FuzzedDataProvider &provider)
{
    std::unordered_map<std::string, uint32_t> policyMap;
    size_t count = provider.ConsumeIntegralInRange<size_t>(0, MAX_COLLECTION_SIZE);
    for (size_t i = 0; i < count; ++i) {
        std::string name = ConsumeName(provider);
        uint32_t policy = provider.ConsumeIntegral<uint32_t>();
        policyMap.emplace(name, policy);
    }
    return policyMap;
}

void FuzzClockApis(const sptr<TimeServiceClient> &client)
{
    int64_t time = 0;
    client->GetWallTimeMs(time);
    client->GetWallTimeNs(time);
    client->GetBootTimeMs(time);
    client->GetBootTimeNs(time);
    client->GetMonotonicTimeMs(time);
    client->GetMonotonicTimeNs(time);
    client->GetThreadTimeMs(time);
    client->GetThreadTimeNs(time);
    client->GetNtpTimeMs(time);
    client->GetRealTimeMs(time);
}

void FuzzTimeZoneApis(FuzzedDataProvider &provider, const sptr<TimeServiceClient> &client)
{
    std::string timezone;
    client->GetTimeZone(timezone);
    client->SetTimeZone(ConsumeName(provider));
    client->SetTimeZoneV9(ConsumeName(provider));
}

void FuzzTimerLifecycle(FuzzedDataProvider &provider, const sptr<TimeServiceClient> &client)
{
    auto timerInfo = ConsumeTimerInfo(provider);
    uint64_t timerId = 0;
    client->CreateTimerV9(timerInfo, timerId);
    if (timerId == 0) {
        timerId = client->CreateTimer(timerInfo);
    }

    uint64_t triggerTime = provider.ConsumeIntegral<uint64_t>();
    client->StartTimerV9(timerId, triggerTime);
    client->StartTimer(timerId, triggerTime);
    client->StopTimerV9(timerId);
    client->StopTimer(timerId);
    client->DestroyTimerAsyncV9(timerId);
    client->DestroyTimerAsync(timerId);
    client->DestroyTimerV9(timerId);
    client->DestroyTimer(timerId);
}

void FuzzTimerPolicyApis(FuzzedDataProvider &provider, const sptr<TimeServiceClient> &client)
{
    int32_t uid = provider.ConsumeIntegral<int32_t>();
    std::set<int> pidList = ConsumePidSet(provider);
    bool isProxy = provider.ConsumeBool();
    bool needRetrigger = provider.ConsumeBool();
    client->ProxyTimer(uid, pidList, isProxy, needRetrigger);

    bool isAdjust = provider.ConsumeBool();
    uint32_t interval = provider.ConsumeIntegral<uint32_t>();
    uint32_t delta = provider.ConsumeIntegral<uint32_t>();
    client->AdjustTimer(isAdjust, interval, delta);
    std::unordered_set<std::string> exemptNames = ConsumeNameSet(provider);
    bool isExemption = provider.ConsumeBool();
    client->SetTimerExemption(exemptNames, isExemption);
    client->SetAdjustPolicy(ConsumePolicyMap(provider));
    client->ResetAllProxy();
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < OHOS::MIN_FUZZ_SIZE) {
        return 0;
    }

    FuzzedDataProvider provider(data, size);
    auto client = TimeServiceClient::GetInstance();
    if (client == nullptr) {
        return 0;
    }

    OHOS::FuzzClockApis(client);
    OHOS::FuzzTimeZoneApis(provider, client);
    OHOS::FuzzTimerLifecycle(provider, client);
    OHOS::FuzzTimerPolicyApis(provider, client);
    return 0;
}
