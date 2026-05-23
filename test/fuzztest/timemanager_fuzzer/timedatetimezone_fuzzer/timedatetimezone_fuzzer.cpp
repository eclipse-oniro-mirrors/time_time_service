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

#include "timedatetimezone_fuzzer.h"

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
constexpr int32_t INIT_CODE = 0;
constexpr int64_t INIT_TIME = 0;
constexpr int LOOP_START = 0;
constexpr size_t MIN_INDEX = 0;
constexpr size_t INDEX_OFFSET = 1;
constexpr int MIN_ITERATIONS = 1;
constexpr int MAX_TZ_LENGTH = 128;
constexpr int LONG_STRING_LENGTH = 256;
constexpr int MAX_ITERATIONS = 5;

const std::vector<std::string> VALID_TIMEZONES = {
    "Asia/Shanghai",
    "Asia/Tokyo",
    "Asia/Seoul",
    "Asia/Singapore",
    "America/New_York",
    "America/Los_Angeles",
    "America/Chicago",
    "Europe/London",
    "Europe/Paris",
    "Europe/Berlin",
    "Australia/Sydney",
    "Pacific/Auckland",
    "UTC",
    "GMT",
    "Etc/GMT+8",
    "Etc/GMT-8"
};

const std::vector<std::string> EDGE_CASE_TIMEZONES = {
    "",
    " ",
    "  ",
    "\t",
    "\n",
    "\r\n",
    "Invalid/Zone",
    "NotExist",
    "123456",
    "Asia/",
    "/Shanghai",
    "Asia//Shanghai",
    std::string(LONG_STRING_LENGTH, 'A'),
    "Asia/Shanghai\0Extra",
    "时区",
    "東京"
};
}

bool FuzzSetTimeZoneValidValues(FuzzedDataProvider &provider)
{
    size_t index = provider.ConsumeIntegralInRange<size_t>(MIN_INDEX, VALID_TIMEZONES.size() - INDEX_OFFSET);
    std::string tzId = VALID_TIMEZONES[index];
    TimeServiceClient::GetInstance()->SetTimeZone(tzId);

    index = provider.ConsumeIntegralInRange<size_t>(MIN_INDEX, VALID_TIMEZONES.size() - INDEX_OFFSET);
    tzId = VALID_TIMEZONES[index];
    TimeServiceClient::GetInstance()->SetTimeZoneV9(tzId);
    return true;
}

bool FuzzSetTimeZoneEdgeCases(FuzzedDataProvider &provider)
{
    for (const auto &tz : EDGE_CASE_TIMEZONES) {
        TimeServiceClient::GetInstance()->SetTimeZone(tz);
        TimeServiceClient::GetInstance()->SetTimeZoneV9(tz);
    }
    return true;
}

bool FuzzSetTimeZoneRandomString(FuzzedDataProvider &provider)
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

bool FuzzSetTimeZoneWithSpecialChars(FuzzedDataProvider &provider)
{
    std::vector<std::string> specialChars = {
        "Asia\x00Shanghai",
        "Asia\x01Shanghai",
        "Asia\x7FShanghai",
        "Asia\xFFShanghai",
        "Asia\"Shanghai",
        "Asia'Shanghai",
        "Asia\\Shanghai",
        "Asia;Shanghai",
        "Asia|Shanghai",
        "Asia&Shanghai",
        "Asia<Shanghai>",
        "Asia$(cmd)",
        "Asia`cmd`"
    };

    for (const auto &tz : specialChars) {
        TimeServiceClient::GetInstance()->SetTimeZone(tz);
    }
    return true;
}

bool FuzzGetTimeZoneAfterSet(FuzzedDataProvider &provider)
{
    std::string tzId = provider.ConsumeRandomLengthString(MAX_TZ_LENGTH);
    TimeServiceClient::GetInstance()->SetTimeZone(tzId);

    std::string getTzId;
    TimeServiceClient::GetInstance()->GetTimeZone(getTzId);

    (void)TimeServiceClient::GetInstance()->GetTimeZone();
    return true;
}

bool FuzzTimeZoneSetGetSequence(FuzzedDataProvider &provider)
{
    int iterations = provider.ConsumeIntegralInRange<int>(MIN_ITERATIONS, MAX_ITERATIONS);
    for (int i = LOOP_START; i < iterations; i++) {
        std::string tzId = provider.ConsumeRandomLengthString(MAX_TZ_LENGTH);
        TimeServiceClient::GetInstance()->SetTimeZone(tzId);
        std::string getTzId;
        TimeServiceClient::GetInstance()->GetTimeZone(getTzId);
    }
    return true;
}

bool FuzzSetTimeWithTimezone(FuzzedDataProvider &provider)
{
    std::string tzId = provider.ConsumeRandomLengthString(MAX_TZ_LENGTH);
    TimeServiceClient::GetInstance()->SetTimeZone(tzId);

    int64_t time = provider.ConsumeIntegral<int64_t>();
    TimeServiceClient::GetInstance()->SetTime(time);

    int64_t wallTime = INIT_TIME;
    TimeServiceClient::GetInstance()->GetWallTimeMs(wallTime);
    return true;
}

bool FuzzTimeZoneBoundaryValues(FuzzedDataProvider &provider)
{
    std::string maxLengthTz(MAX_TZ_LENGTH, 'X');
    TimeServiceClient::GetInstance()->SetTimeZone(maxLengthTz);

    std::string singleChar = "A";
    TimeServiceClient::GetInstance()->SetTimeZone(singleChar);

    std::string twoChars = "AB";
    TimeServiceClient::GetInstance()->SetTimeZone(twoChars);

    std::string utcOffset = "UTC+08:00";
    TimeServiceClient::GetInstance()->SetTimeZone(utcOffset);

    std::string gmtOffset = "GMT-05:00";
    TimeServiceClient::GetInstance()->SetTimeZone(gmtOffset);
    return true;
}

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return OHOS::FUZZ_SUCCESS;
    }

    FuzzedDataProvider provider(data, size);
    OHOS::FuzzSetTimeZoneValidValues(provider);
    OHOS::FuzzSetTimeZoneEdgeCases(provider);
    OHOS::FuzzSetTimeZoneRandomString(provider);
    OHOS::FuzzSetTimeZoneWithSpecialChars(provider);
    OHOS::FuzzGetTimeZoneAfterSet(provider);
    OHOS::FuzzTimeZoneSetGetSequence(provider);
    OHOS::FuzzSetTimeWithTimezone(provider);
    OHOS::FuzzTimeZoneBoundaryValues(provider);
    return OHOS::FUZZ_SUCCESS;
}
