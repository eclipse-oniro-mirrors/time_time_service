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

#include "timeadjusttimer_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <fuzzer/FuzzedDataProvider.h>

#include "time_service_client.h"

using namespace OHOS::MiscServices;

namespace OHOS {
namespace {
constexpr int FUZZ_SUCCESS = 0;
constexpr uint32_t ZERO_VALUE = 0;
constexpr int LOOP_START = 0;
constexpr int MIN_COUNT = 0;
constexpr int MAX_POLICY_COUNT = 10;
constexpr int MAX_NAME_LENGTH = 64;
constexpr int MAX_EXEMPTION_COUNT = 10;
}

bool FuzzAdjustTimerWithParams(FuzzedDataProvider &provider)
{
    bool isAdjust = provider.ConsumeBool();
    uint32_t interval = provider.ConsumeIntegral<uint32_t>();
    uint32_t delta = provider.ConsumeIntegral<uint32_t>();
    TimeServiceClient::GetInstance()->AdjustTimer(isAdjust, interval, delta);
    return true;
}

bool FuzzAdjustTimerEdgeCases(FuzzedDataProvider &provider)
{
    TimeServiceClient::GetInstance()->AdjustTimer(true, ZERO_VALUE, ZERO_VALUE);
    TimeServiceClient::GetInstance()->AdjustTimer(false, ZERO_VALUE, ZERO_VALUE);
    TimeServiceClient::GetInstance()->AdjustTimer(true, UINT32_MAX, ZERO_VALUE);
    TimeServiceClient::GetInstance()->AdjustTimer(true, ZERO_VALUE, UINT32_MAX);
    TimeServiceClient::GetInstance()->AdjustTimer(true, UINT32_MAX, UINT32_MAX);

    uint32_t interval = provider.ConsumeIntegral<uint32_t>();
    uint32_t delta = provider.ConsumeIntegral<uint32_t>();
    TimeServiceClient::GetInstance()->AdjustTimer(true, interval, delta);
    TimeServiceClient::GetInstance()->AdjustTimer(false, interval, delta);
    return true;
}

bool FuzzSetTimerExemptionWithRandomNames(FuzzedDataProvider &provider)
{
    std::unordered_set<std::string> nameArr;
    int count = provider.ConsumeIntegralInRange<int>(MIN_COUNT, MAX_EXEMPTION_COUNT);
    for (int i = LOOP_START; i < count; i++) {
        std::string name = provider.ConsumeRandomLengthString(MAX_NAME_LENGTH);
        nameArr.insert(name);
    }
    bool isExemption = provider.ConsumeBool();
    TimeServiceClient::GetInstance()->SetTimerExemption(nameArr, isExemption);
    return true;
}

bool FuzzSetTimerExemptionEdgeCases(FuzzedDataProvider &provider)
{
    std::unordered_set<std::string> emptySet;
    TimeServiceClient::GetInstance()->SetTimerExemption(emptySet, true);
    TimeServiceClient::GetInstance()->SetTimerExemption(emptySet, false);

    std::unordered_set<std::string> singleNameSet;
    singleNameSet.insert(provider.ConsumeRandomLengthString(MAX_NAME_LENGTH));
    TimeServiceClient::GetInstance()->SetTimerExemption(singleNameSet, true);

    std::unordered_set<std::string> specialCharSet;
    specialCharSet.insert("");
    specialCharSet.insert(" ");
    specialCharSet.insert("\t\n");
    TimeServiceClient::GetInstance()->SetTimerExemption(specialCharSet, false);
    return true;
}

bool FuzzSetAdjustPolicyWithRandomMap(FuzzedDataProvider &provider)
{
    std::unordered_map<std::string, uint32_t> policyMap;
    int count = provider.ConsumeIntegralInRange<int>(MIN_COUNT, MAX_POLICY_COUNT);
    for (int i = LOOP_START; i < count; i++) {
        std::string name = provider.ConsumeRandomLengthString(MAX_NAME_LENGTH);
        uint32_t value = provider.ConsumeIntegral<uint32_t>();
        policyMap.insert({name, value});
    }
    TimeServiceClient::GetInstance()->SetAdjustPolicy(policyMap);
    return true;
}

bool FuzzSetAdjustPolicyEdgeCases(FuzzedDataProvider &provider)
{
    std::unordered_map<std::string, uint32_t> emptyMap;
    TimeServiceClient::GetInstance()->SetAdjustPolicy(emptyMap);

    std::unordered_map<std::string, uint32_t> singleEntryMap;
    singleEntryMap.insert({"test_policy", provider.ConsumeIntegral<uint32_t>()});
    TimeServiceClient::GetInstance()->SetAdjustPolicy(singleEntryMap);

    std::unordered_map<std::string, uint32_t> edgeValuesMap;
    edgeValuesMap.insert({"zero_value", ZERO_VALUE});
    edgeValuesMap.insert({"max_value", UINT32_MAX});
    TimeServiceClient::GetInstance()->SetAdjustPolicy(edgeValuesMap);

    std::unordered_map<std::string, uint32_t> specialKeyMap;
    specialKeyMap.insert({"", provider.ConsumeIntegral<uint32_t>()});
    specialKeyMap.insert({" ", provider.ConsumeIntegral<uint32_t>()});
    TimeServiceClient::GetInstance()->SetAdjustPolicy(specialKeyMap);
    return true;
}

bool FuzzResetAllProxyAfterAdjust(FuzzedDataProvider &provider)
{
    bool isAdjust = provider.ConsumeBool();
    uint32_t interval = provider.ConsumeIntegral<uint32_t>();
    uint32_t delta = provider.ConsumeIntegral<uint32_t>();
    TimeServiceClient::GetInstance()->AdjustTimer(isAdjust, interval, delta);
    TimeServiceClient::GetInstance()->ResetAllProxy();
    return true;
}

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return OHOS::FUZZ_SUCCESS;
    }

    FuzzedDataProvider provider(data, size);
    OHOS::FuzzAdjustTimerWithParams(provider);
    OHOS::FuzzAdjustTimerEdgeCases(provider);
    OHOS::FuzzSetTimerExemptionWithRandomNames(provider);
    OHOS::FuzzSetTimerExemptionEdgeCases(provider);
    OHOS::FuzzSetAdjustPolicyWithRandomMap(provider);
    OHOS::FuzzSetAdjustPolicyEdgeCases(provider);
    OHOS::FuzzResetAllProxyAfterAdjust(provider);
    return OHOS::FUZZ_SUCCESS;
}
