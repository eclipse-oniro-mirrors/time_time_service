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

#include "timeclientapi_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <set>
#include <fuzzer/FuzzedDataProvider.h>

#include "time_service_client.h"

using namespace OHOS::MiscServices;

namespace OHOS {
namespace {
constexpr int FUZZ_SUCCESS = 0;
constexpr int32_t INIT_CODE = 0;
constexpr int64_t INIT_TIME = 0;
constexpr int32_t ZERO_UID = 0;
constexpr int32_t INVALID_UID = -1;
constexpr int LOOP_START = 0;
constexpr int MIN_PID_COUNT = 0;
constexpr int MAX_TZ_LENGTH = 64;
constexpr int MAX_PID_COUNT = 10;
}

bool FuzzSetTimeAllOverloads(FuzzedDataProvider &provider)
{
    int64_t time = provider.ConsumeIntegral<int64_t>();
    TimeServiceClient::GetInstance()->SetTime(time);

    time = provider.ConsumeIntegral<int64_t>();
    int32_t code = INIT_CODE;
    TimeServiceClient::GetInstance()->SetTime(time, code);

    time = provider.ConsumeIntegral<int64_t>();
    TimeServiceClient::GetInstance()->SetTimeV9(time);
    return true;
}

bool FuzzSetTimeZoneAllOverloads(FuzzedDataProvider &provider)
{
    std::string tzId = provider.ConsumeRandomLengthString(MAX_TZ_LENGTH);
    TimeServiceClient::GetInstance()->SetTimeZone(tzId);

    tzId = provider.ConsumeRandomLengthString(MAX_TZ_LENGTH);
    int32_t code = INIT_CODE;
    TimeServiceClient::GetInstance()->SetTimeZone(tzId, code);

    tzId = provider.ConsumeRandomLengthString(MAX_TZ_LENGTH);
    TimeServiceClient::GetInstance()->SetTimeZoneV9(tzId);
    return true;
}

bool FuzzGetTimeZoneAllOverloads(FuzzedDataProvider &provider)
{
    (void)TimeServiceClient::GetInstance()->GetTimeZone();

    std::string tzId;
    TimeServiceClient::GetInstance()->GetTimeZone(tzId);
    return true;
}

bool FuzzGetWallTimeAllOverloads(FuzzedDataProvider &provider)
{
    (void)TimeServiceClient::GetInstance()->GetWallTimeMs();
    int64_t timeMs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetWallTimeMs(timeMs);

    (void)TimeServiceClient::GetInstance()->GetWallTimeNs();
    int64_t timeNs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetWallTimeNs(timeNs);
    return true;
}

bool FuzzGetBootTimeAllOverloads(FuzzedDataProvider &provider)
{
    (void)TimeServiceClient::GetInstance()->GetBootTimeMs();
    int64_t timeMs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetBootTimeMs(timeMs);

    (void)TimeServiceClient::GetInstance()->GetBootTimeNs();
    int64_t timeNs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetBootTimeNs(timeNs);
    return true;
}

bool FuzzGetMonotonicTimeAllOverloads(FuzzedDataProvider &provider)
{
    (void)TimeServiceClient::GetInstance()->GetMonotonicTimeMs();
    int64_t timeMs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetMonotonicTimeMs(timeMs);

    (void)TimeServiceClient::GetInstance()->GetMonotonicTimeNs();
    int64_t timeNs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetMonotonicTimeNs(timeNs);
    return true;
}

bool FuzzGetThreadTimeAllOverloads(FuzzedDataProvider &provider)
{
    (void)TimeServiceClient::GetInstance()->GetThreadTimeMs();
    int64_t timeMs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetThreadTimeMs(timeMs);

    (void)TimeServiceClient::GetInstance()->GetThreadTimeNs();
    int64_t timeNs = INIT_TIME;
    TimeServiceClient::GetInstance()->GetThreadTimeNs(timeNs);
    return true;
}

bool FuzzAutoTimeApi(FuzzedDataProvider &provider)
{
    bool autoTime = provider.ConsumeBool();
    TimeServiceClient::GetInstance()->SetAutoTime(autoTime);

    autoTime = provider.ConsumeBool();
    TimeServiceClient::GetInstance()->SetAutoTime(autoTime);
    return true;
}

bool FuzzNtpAndRealTimeApis(FuzzedDataProvider &provider)
{
    int64_t ntpTime = INIT_TIME;
    TimeServiceClient::GetInstance()->GetNtpTimeMs(ntpTime);

    int64_t realTime = INIT_TIME;
    TimeServiceClient::GetInstance()->GetRealTimeMs(realTime);
    return true;
}

bool FuzzProxyTimerWithVariousParams(FuzzedDataProvider &provider)
{
    int32_t uid = provider.ConsumeIntegral<int32_t>();
    std::set<int> pidList;
    int pidCount = provider.ConsumeIntegralInRange<int>(MIN_PID_COUNT, MAX_PID_COUNT);
    for (int i = LOOP_START; i < pidCount; i++) {
        pidList.insert(provider.ConsumeIntegral<int>());
    }
    bool isProxy = provider.ConsumeBool();
    bool needRetrigger = provider.ConsumeBool();

    TimeServiceClient::GetInstance()->ProxyTimer(uid, pidList, isProxy, needRetrigger);
    return true;
}

bool FuzzProxyTimerEdgeCases(FuzzedDataProvider &provider)
{
    std::set<int> emptySet;
    TimeServiceClient::GetInstance()->ProxyTimer(ZERO_UID, emptySet, true, true);
    TimeServiceClient::GetInstance()->ProxyTimer(ZERO_UID, emptySet, false, false);
    TimeServiceClient::GetInstance()->ProxyTimer(INVALID_UID, emptySet, true, false);

    std::set<int> singlePid;
    singlePid.insert(provider.ConsumeIntegral<int>());
    TimeServiceClient::GetInstance()->ProxyTimer(provider.ConsumeIntegral<int32_t>(), singlePid, true, true);
    return true;
}

bool FuzzResetAllProxy(FuzzedDataProvider &provider)
{
    TimeServiceClient::GetInstance()->ResetAllProxy();
    TimeServiceClient::GetInstance()->ResetAllProxy();
    return true;
}

bool FuzzTimeApiSequence(FuzzedDataProvider &provider)
{
    int64_t time = provider.ConsumeIntegral<int64_t>();
    TimeServiceClient::GetInstance()->SetTime(time);

    std::string tzId = provider.ConsumeRandomLengthString(MAX_TZ_LENGTH);
    TimeServiceClient::GetInstance()->SetTimeZone(tzId);

    int64_t wallTime = INIT_TIME;
    TimeServiceClient::GetInstance()->GetWallTimeMs(wallTime);

    int64_t bootTime = INIT_TIME;
    TimeServiceClient::GetInstance()->GetBootTimeMs(bootTime);

    int64_t monoTime = INIT_TIME;
    TimeServiceClient::GetInstance()->GetMonotonicTimeMs(monoTime);

    int64_t threadTime = INIT_TIME;
    TimeServiceClient::GetInstance()->GetThreadTimeMs(threadTime);

    std::string currentTz;
    TimeServiceClient::GetInstance()->GetTimeZone(currentTz);
    return true;
}

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return OHOS::FUZZ_SUCCESS;
    }

    FuzzedDataProvider provider(data, size);
    OHOS::FuzzSetTimeAllOverloads(provider);
    OHOS::FuzzSetTimeZoneAllOverloads(provider);
    OHOS::FuzzGetTimeZoneAllOverloads(provider);
    OHOS::FuzzGetWallTimeAllOverloads(provider);
    OHOS::FuzzGetBootTimeAllOverloads(provider);
    OHOS::FuzzGetMonotonicTimeAllOverloads(provider);
    OHOS::FuzzGetThreadTimeAllOverloads(provider);
    OHOS::FuzzAutoTimeApi(provider);
    OHOS::FuzzNtpAndRealTimeApis(provider);
    OHOS::FuzzProxyTimerWithVariousParams(provider);
    OHOS::FuzzProxyTimerEdgeCases(provider);
    OHOS::FuzzResetAllProxy(provider);
    OHOS::FuzzTimeApiSequence(provider);
    return OHOS::FUZZ_SUCCESS;
}
