/************************************************************************************
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:
  
  Copyright 2018 RDK Management
  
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

#include "platform_common.h"
#include "bus.h"
#include "wifi_dml.h"
#include "misc.h"
#include "ccsp.h"
#include "wifi_mgr.h"
#if defined(FEATURE_SUPPORT_RDKLOG)
#include "ccsp_trace.h"
#endif

int platform_init(bus_handle_t *handle)
{
#if defined(FEATURE_SUPPORT_RDKLOG)
    RDK_LOGGER_INIT();
    wifi_util_dbg_print(WIFI_MGR,"%s:%d: RDK_LOGGER_INIT done!\n", __func__, __LINE__);
#endif

    /* Initialize RBUS descriptor */
    bus_init(handle);

    /* Initialize ccsp trace and log methods */
    wifi_ccsp_rdkb_init(get_wificcsp_obj());
#if defined(ONEWIFI_DML_SUPPORT) || defined(ONEWIFI_JSON_DML_SUPPORT)
    /* Initialize Data Model descriptor */
    wifi_dml_init(get_wifidml_obj());
#endif
    /* Initialize misc data and descriptor */
    wifi_misc_init(get_wifimisc_obj());

    /* t2_events_, v_secure_system etc init */
    // system_init();
    return 0;
}
