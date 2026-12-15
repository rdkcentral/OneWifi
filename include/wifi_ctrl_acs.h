/************************************************************************************
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:

  Copyright 2026 RDK Management

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
**************************************************************************/

#ifndef WIFI_CTRL_ACS_H
#define WIFI_CTRL_ACS_H

#include "wifi_ctrl.h"
#include "wifi_hal.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Set handler of Device.WiFi.X_RDKCENTRAL-COM_StartACS.
 *
 * Queues the JSON exclusion list for process_start_acs_command().
 *
 * @return bus_error_success when the request is queued
 */
bus_error_t set_StartACS(char *name, raw_data_t *p_data, bus_user_data_t *user_data);

/**
 * @brief Apply a StartACS request (control queue).
 *
 * @param[in] ctrl  wifi control context
 * @param[in] data  JSON string with its terminator
 * @param[in] len   length of data with the terminator
 */
void process_start_acs_command(wifi_ctrl_t *ctrl, void *data, unsigned int len);

#ifdef __cplusplus
}
#endif

#endif /* WIFI_CTRL_ACS_H */
