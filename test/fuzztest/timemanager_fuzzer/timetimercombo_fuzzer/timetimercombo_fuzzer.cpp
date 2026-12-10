/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "timetimercombo_fuzzer.h"
#include "timer_info.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include "time_service_client.h"

using namespace OHOS::MiscServices;

namespace OHOS {
namespace {
constexpr int FUZZ_SUCCESS = 0;
constexpr uint64_t INVALID_TIMER_ID = 0;
constexpr int32_t SUCCESS_RET = 0;
constexpr int LOOP_START = 0;
constexpr int MIN_TYPE_INDEX = 0;
constexpr int MIN_TIMER_COUNT = 1;
constexpr int MAX_TIMER_COUNT = 5;
constexpr uint64_t MIN_INTERVAL_MS = 1000;
constexpr uint64_t MAX_INTERVAL_MS = 10000;
constexpr uint64_t MIN_TRIGGER_MS = 100;
constexpr uint64_t MAX_TRIGGER_MS = 5000;
constexpr int TIMER_TYPE_COUNT = 4;
constexpr int MAX_TYPE_INDEX = TIMER_TYPE_COUNT - 1;
constexpr int MAX_NAME_LENGTH = 32;
constexpr int MAX_REPEAT_COUNT = 3;
}

namespace MiscServices {
class FuzzTimerInfo : public ITimerInfo {
public:
    FuzzTimerInfo() = default;
    ~FuzzTimerInfo() override = default;

    void OnTrigger() override {}
    void SetType(const int &timerType) override { type = timerType; }
    void SetRepeat(bool isRepeat) override { repeat = isRepeat; }
    void SetInterval(const uint64_t &timerInterval) override { interval = timerInterval; }
    void SetWantAgent(std::shared_ptr<AbilityRuntime::WantAgent::WantAgent> agent) override
    {
        wantAgent = agent;
    }
};
} // namespace MiscServices

bool FuzzTimerCreateStartStopDestroy(FuzzedDataProvider &provider)
{
    auto timerInfo = std::make_shared<MiscServices::FuzzTimerInfo>();
    int timerType = provider.ConsumeIntegralInRange<int>(MIN_TYPE_INDEX, MAX_TYPE_INDEX);
    bool isRepeat = provider.ConsumeBool();
    uint64_t interval = provider.ConsumeIntegralInRange<uint64_t>(MIN_INTERVAL_MS, MAX_INTERVAL_MS);

    timerInfo->SetType(timerType);
    timerInfo->SetRepeat(isRepeat);
    timerInfo->SetInterval(interval);
    timerInfo->SetDisposable(provider.ConsumeBool());
    timerInfo->SetAutoRestore(provider.ConsumeBool());
    timerInfo->SetName(provider.ConsumeRandomLengthString(MAX_NAME_LENGTH));

    uint64_t timerId = TimeServiceClient::GetInstance()->CreateTimer(timerInfo);
    if (timerId == INVALID_TIMER_ID) {
        return true;
    }

    uint64_t triggerTime = provider.ConsumeIntegralInRange<uint64_t>(MIN_TRIGGER_MS, MAX_TRIGGER_MS);
    TimeServiceClient::GetInstance()->StartTimer(timerId, triggerTime);
    TimeServiceClient::GetInstance()->StopTimer(timerId);
    TimeServiceClient::GetInstance()->DestroyTimer(timerId);
    return true;
}

bool FuzzTimerCreateStartDestroyAsync(FuzzedDataProvider &provider)
{
    auto timerInfo = std::make_shared<MiscServices::FuzzTimerInfo>();
    int timerType = provider.ConsumeIntegralInRange<int>(MIN_TYPE_INDEX, MAX_TYPE_INDEX);
    uint64_t interval = provider.ConsumeIntegralInRange<uint64_t>(MIN_INTERVAL_MS, MAX_INTERVAL_MS);

    timerInfo->SetType(timerType);
    timerInfo->SetRepeat(provider.ConsumeBool());
    timerInfo->SetInterval(interval);

    uint64_t timerId = INVALID_TIMER_ID;
    int32_t ret = TimeServiceClient::GetInstance()->CreateTimerV9(timerInfo, timerId);
    if (ret != SUCCESS_RET || timerId == INVALID_TIMER_ID) {
        return true;
    }

    uint64_t triggerTime = provider.ConsumeIntegralInRange<uint64_t>(MIN_TRIGGER_MS, MAX_TRIGGER_MS);
    TimeServiceClient::GetInstance()->StartTimerV9(timerId, triggerTime);
    TimeServiceClient::GetInstance()->DestroyTimerAsync(timerId);
    return true;
}

bool FuzzTimerMultipleCreate(FuzzedDataProvider &provider)
{
    std::vector<uint64_t> timerIds;
    int timerCount = provider.ConsumeIntegralInRange<int>(MIN_TIMER_COUNT, MAX_TIMER_COUNT);

    for (int i = LOOP_START; i < timerCount; i++) {
        auto timerInfo = std::make_shared<MiscServices::FuzzTimerInfo>();
        timerInfo->SetType(provider.ConsumeIntegralInRange<int>(MIN_TYPE_INDEX, MAX_TYPE_INDEX));
        timerInfo->SetRepeat(provider.ConsumeBool());
        timerInfo->SetInterval(provider.ConsumeIntegralInRange<uint64_t>(MIN_INTERVAL_MS, MAX_INTERVAL_MS));

        uint64_t timerId = INVALID_TIMER_ID;
        int32_t ret = TimeServiceClient::GetInstance()->CreateTimerV9(timerInfo, timerId);
        if (ret == SUCCESS_RET && timerId != INVALID_TIMER_ID) {
            timerIds.push_back(timerId);
        }
    }

    for (auto timerId : timerIds) {
        uint64_t triggerTime = provider.ConsumeIntegralInRange<uint64_t>(MIN_TRIGGER_MS, MAX_TRIGGER_MS);
        TimeServiceClient::GetInstance()->StartTimerV9(timerId, triggerTime);
    }

    for (auto timerId : timerIds) {
        TimeServiceClient::GetInstance()->StopTimerV9(timerId);
    }

    for (auto timerId : timerIds) {
        TimeServiceClient::GetInstance()->DestroyTimerV9(timerId);
    }
    return true;
}

bool FuzzTimerStartWithoutCreate(FuzzedDataProvider &provider)
{
    uint64_t fakeTimerId = provider.ConsumeIntegral<uint64_t>();
    uint64_t triggerTime = provider.ConsumeIntegral<uint64_t>();
    TimeServiceClient::GetInstance()->StartTimer(fakeTimerId, triggerTime);
    TimeServiceClient::GetInstance()->StartTimerV9(fakeTimerId, triggerTime);
    return true;
}

bool FuzzTimerStopWithoutStart(FuzzedDataProvider &provider)
{
    auto timerInfo = std::make_shared<MiscServices::FuzzTimerInfo>();
    timerInfo->SetType(provider.ConsumeIntegralInRange<int>(MIN_TYPE_INDEX, MAX_TYPE_INDEX));
    timerInfo->SetRepeat(false);
    timerInfo->SetInterval(MIN_INTERVAL_MS);

    uint64_t timerId = INVALID_TIMER_ID;
    int32_t ret = TimeServiceClient::GetInstance()->CreateTimerV9(timerInfo, timerId);
    if (ret == SUCCESS_RET && timerId != INVALID_TIMER_ID) {
        TimeServiceClient::GetInstance()->StopTimerV9(timerId);
        TimeServiceClient::GetInstance()->DestroyTimerV9(timerId);
    }
    return true;
}

bool FuzzTimerDoubleDestroy(FuzzedDataProvider &provider)
{
    auto timerInfo = std::make_shared<MiscServices::FuzzTimerInfo>();
    timerInfo->SetType(provider.ConsumeIntegralInRange<int>(MIN_TYPE_INDEX, MAX_TYPE_INDEX));
    timerInfo->SetRepeat(false);
    timerInfo->SetInterval(MIN_INTERVAL_MS);

    uint64_t timerId = TimeServiceClient::GetInstance()->CreateTimer(timerInfo);
    if (timerId != INVALID_TIMER_ID) {
        TimeServiceClient::GetInstance()->DestroyTimer(timerId);
        TimeServiceClient::GetInstance()->DestroyTimer(timerId);
    }
    return true;
}

bool FuzzTimerRepeatStartStop(FuzzedDataProvider &provider)
{
    auto timerInfo = std::make_shared<MiscServices::FuzzTimerInfo>();
    timerInfo->SetType(provider.ConsumeIntegralInRange<int>(MIN_TYPE_INDEX, MAX_TYPE_INDEX));
    timerInfo->SetRepeat(true);
    timerInfo->SetInterval(MIN_INTERVAL_MS);

    uint64_t timerId = INVALID_TIMER_ID;
    int32_t ret = TimeServiceClient::GetInstance()->CreateTimerV9(timerInfo, timerId);
    if (ret != SUCCESS_RET || timerId == INVALID_TIMER_ID) {
        return true;
    }

    int repeatCount = provider.ConsumeIntegralInRange<int>(MIN_TIMER_COUNT, MAX_REPEAT_COUNT);
    for (int i = LOOP_START; i < repeatCount; i++) {
        uint64_t triggerTime = provider.ConsumeIntegralInRange<uint64_t>(MIN_TRIGGER_MS, MAX_TRIGGER_MS);
        TimeServiceClient::GetInstance()->StartTimerV9(timerId, triggerTime);
        TimeServiceClient::GetInstance()->StopTimerV9(timerId);
    }

    TimeServiceClient::GetInstance()->DestroyTimerV9(timerId);
    return true;
}

bool FuzzTimerDisposable(FuzzedDataProvider &provider)
{
    auto timerInfo = std::make_shared<MiscServices::FuzzTimerInfo>();
    timerInfo->SetType(provider.ConsumeIntegralInRange<int>(MIN_TYPE_INDEX, MAX_TYPE_INDEX));
    timerInfo->SetRepeat(false);
    timerInfo->SetInterval(MIN_INTERVAL_MS);
    timerInfo->SetDisposable(true);

    uint64_t timerId = INVALID_TIMER_ID;
    int32_t ret = TimeServiceClient::GetInstance()->CreateTimerV9(timerInfo, timerId);
    if (ret == SUCCESS_RET && timerId != INVALID_TIMER_ID) {
        uint64_t triggerTime = provider.ConsumeIntegralInRange<uint64_t>(MIN_TRIGGER_MS, MAX_TRIGGER_MS);
        TimeServiceClient::GetInstance()->StartTimerV9(timerId, triggerTime);
        TimeServiceClient::GetInstance()->DestroyTimerV9(timerId);
    }
    return true;
}

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return OHOS::FUZZ_SUCCESS;
    }

    FuzzedDataProvider provider(data, size);
    OHOS::FuzzTimerCreateStartStopDestroy(provider);
    OHOS::FuzzTimerCreateStartDestroyAsync(provider);
    OHOS::FuzzTimerMultipleCreate(provider);
    OHOS::FuzzTimerStartWithoutCreate(provider);
    OHOS::FuzzTimerStopWithoutStart(provider);
    OHOS::FuzzTimerDoubleDestroy(provider);
    OHOS::FuzzTimerRepeatStartStop(provider);
    OHOS::FuzzTimerDisposable(provider);
    return OHOS::FUZZ_SUCCESS;
}
