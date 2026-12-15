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

#include "const.h"
#include "log.h"
#include "wifi_passpoint.h"
#include "wifi_hal.h"
#include "wifi_ctrl.h"
#include "wifi_mgr.h"
#include "wifi_util.h"
#include "wifi_monitor.h"
#include "wifi_webconfig.h"
#include "run_qmgr.h"
#include "wifi_stubs.h"
#include "lq_ipc_sender.h"
#include "wifi_linkquality_libs.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <unistd.h>
#include <limits.h>
#include <stddef.h>
#include <errno.h>
#include <math.h>

#define MAX_EVENT_NAME_SIZE 200
#define MAX_STR_LEN 128
#define MAX_BUFF_LEN 256
#define MAX_TELEMETRY_BUFF_LEN 64
#define MAX_STATUS_LEN 5
#define STA_STATUS_DISCONNECTED 1

hotspot_timing_t g_hotspot_timing;
apply_ignite_config_t g_apply_ignite_config;

static const char *wifi_health_log = "/rdklogs/logs/wifihealth.txt";

/* Runtime-only ignite flag; not in g_wei_param_table because
 * get_ctrl_wei_rfc_parameters() re-copies that struct from the OVSDB mirror on
 * every call, which would clobber it. */
static bool g_wei_ignite_enable = false;

/* Defined with the WEI RFC provider table further down. */
static int wei_lookup_param(const char *name);

static int get_subdoc_type(wifi_provider_response_t *response, webconfig_subdoc_type_t *subdoc,
    char *eventName)
{
    int ret = 0;
    switch (response->data_type) {
    case mon_stats_type_radio_channel_stats:
        *subdoc = webconfig_subdoc_type_radio_stats;
        switch (response->args.scan_mode) {
        case WIFI_RADIO_SCAN_MODE_ONCHAN:
            sprintf(eventName, "Device.WiFi.CollectStats.Radio.%d.ScanMode.on_channel.ChannelStats",
                (response->args.radio_index) + 1);
            break;
        case WIFI_RADIO_SCAN_MODE_OFFCHAN:
            sprintf(eventName,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.off_channel.ChannelStats",
                (response->args.radio_index) + 1);
            break;
        case WIFI_RADIO_SCAN_MODE_FULL:
            sprintf(eventName,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.full_channel.ChannelStats",
                (response->args.radio_index) + 1);
            break;
        default:
            wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid scan_mode %d\n", __func__, __LINE__,
                response->args.scan_mode);
            ret = -1;
        }
        break;
    case mon_stats_type_neighbor_stats:
        *subdoc = webconfig_subdoc_type_neighbor_stats;
        switch (response->args.scan_mode) {
        case WIFI_RADIO_SCAN_MODE_ONCHAN:
            sprintf(eventName,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.on_channel.NeighborStats",
                (response->args.radio_index) + 1);
            break;
        case WIFI_RADIO_SCAN_MODE_OFFCHAN:
            sprintf(eventName,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.off_channel.NeighborStats",
                (response->args.radio_index) + 1);
            break;
        case WIFI_RADIO_SCAN_MODE_FULL:
            sprintf(eventName,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.full_channel.NeighborStats",
                (response->args.radio_index) + 1);
            break;
        default:
            wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid scan_mode %d\n", __func__, __LINE__,
                response->args.scan_mode);
            ret = -1;
        }
        break;
    case mon_stats_type_associated_device_stats:
        *subdoc = webconfig_subdoc_type_assocdev_stats;
        sprintf(eventName, "Device.WiFi.CollectStats.AccessPoint.%d.AssociatedDeviceStats",
            (response->args.vap_index) + 1);
        break;
    case mon_stats_type_radio_diagnostic_stats:
        *subdoc = webconfig_subdoc_type_radiodiag_stats;
        sprintf(eventName, "Device.WiFi.CollectStats.Radio.%d.RadioDiagnosticStats",
            (response->args.radio_index) + 1);
        break;
    case mon_stats_type_radio_temperature:
        *subdoc = webconfig_subdoc_type_radio_temperature;
        sprintf(eventName, "Device.WiFi.CollectStats.Radio.%d.RadioTemperatureStats",
            (response->args.radio_index) + 1);
        break;
    default:
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid stats type %d\n", __func__, __LINE__,
            response->data_type);
        ret = -1;
        break;
    }
    return ret;
}

static inline double hotspot_timing_elapsed_sec(const struct timespec *start,
                                                const struct timespec *end)
{
    if (start->tv_sec == 0 || end->tv_sec == 0) {
        wifi_util_error_print(WIFI_CTRL,
            "HOTSPOT_TIMING: [elapsed_sec] invalid timestamp "
            "Time_1=%ld Time_2=%ld\n",
            (long)start->tv_sec, (long)end->tv_sec);
        return 0.0;
    }

    long sec  = (long)(end->tv_sec  - start->tv_sec);
    long nsec = (long)(end->tv_nsec - start->tv_nsec);

    if (nsec < 0) {
        sec  -= 1;
        nsec += 1000000000L;
    }

    double elapsed = (double)sec + (double)nsec / 1000000000.0;

    wifi_util_dbg_print(WIFI_CTRL,
        "HOTSPOT_TIMING: [elapsed_sec] "
        "start=%ld.%09ld end=%ld.%09ld elapsed=%.3f sec\n",
        (long)start->tv_sec, (long)start->tv_nsec,
        (long)end->tv_sec,   (long)end->tv_nsec,
        elapsed);

    return elapsed;
}

/* ------------------------------------------------------------------ */
/* hotspot_timing_start()                                               */
/* Called : start_station_vaps() when rf_status == true                */
/* ------------------------------------------------------------------ */
void hotspot_timing_start(void)
{
    clock_gettime(CLOCK_MONOTONIC, &g_hotspot_timing.start_time);

    memset(&g_hotspot_timing.target_detection_time, 0, sizeof(struct timespec));
    memset(&g_hotspot_timing.end_time,              0, sizeof(struct timespec));
    memset(&g_hotspot_timing.disconnection_time,    0, sizeof(struct timespec));

    wifi_util_dbg_print(WIFI_CTRL,
        "HOTSPOT_TIMING: [start] start_time = %ld sec %ld nsec\n",
        (long)g_hotspot_timing.start_time.tv_sec,
        (long)g_hotspot_timing.start_time.tv_nsec);
}

/* ------------------------------------------------------------------ */
/* hotspot_timing_stop()                                                */
/* Called : start_station_vaps() when rf_status == false               */
/* ------------------------------------------------------------------ */
void hotspot_timing_stop(void)
{
    wifi_util_info_print(WIFI_CTRL,
        "HOTSPOT_TIMING: [stop] RF restored – clearing all timestamps\n");

    memset(&g_hotspot_timing, 0, sizeof(hotspot_timing_t));
}

/* ------------------------------------------------------------------ */
/* hotspot_timing_target_detected()                                     */
/* Called : ext_try_connecting() when target candidate is found         */
/* ------------------------------------------------------------------ */
void hotspot_timing_target_detected(void)
{
    char tmp[MAX_STR_LEN] = {0};
    double target_detection_duration = 0.00;
    char buff[MAX_BUFF_LEN] = {0};
    char telemetry_buf[MAX_TELEMETRY_BUFF_LEN] = {0};

    /* Already recorded for this attempt — skip */
    if (g_hotspot_timing.target_detection_time.tv_sec != 0) {
        wifi_util_info_print(WIFI_CTRL,
            "HOTSPOT_TIMING: [target_detected] already recorded "
            "(%ld sec) – skip\n",
            (long)g_hotspot_timing.target_detection_time.tv_sec);
        return;
    }

    clock_gettime(CLOCK_MONOTONIC, &g_hotspot_timing.target_detection_time);
    get_formatted_time(tmp);
    target_detection_duration = hotspot_timing_elapsed_sec(&g_hotspot_timing.start_time,
		    &g_hotspot_timing.target_detection_time);

    snprintf(buff, MAX_BUFF_LEN, "%s WIFI_IGNITE_HOTSPOT_TARGET_DETECTION_TIME:%.3f\n", tmp, target_detection_duration);
    write_to_file(wifi_health_log, buff);
    snprintf(telemetry_buf, MAX_TELEMETRY_BUFF_LEN, "%.3f", target_detection_duration);
    get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_HOTSPOT_TARGET_DETECTION_TIME", telemetry_buf);
    wifi_util_dbg_print(WIFI_CTRL,
		    "HOTSPOT_TIMING: [target_detected] target_detection_time = "
		    "%ld sec %ld nsec\n",
        (long)g_hotspot_timing.target_detection_time.tv_sec,
        (long)g_hotspot_timing.target_detection_time.tv_nsec);
}

/* ------------------------------------------------------------------ */
/* hotspot_timing_connected()                                           */
/* Called : process_ext_sta_conn_status() on connected event           */
/* Note   : end_time preserved for disconnected() check                */
/*          Only target_detection_time is reset here                   */
/* ------------------------------------------------------------------ */
void hotspot_timing_connected(unsigned int vap_index, char *bssid_str)
{
    char tmp[MAX_STR_LEN] = {0};
    double connection_duration = 0.00;
    char buff[MAX_BUFF_LEN] = {0};
    char telemetry_buf[MAX_TELEMETRY_BUFF_LEN] = {0};
    clock_gettime(CLOCK_MONOTONIC, &g_hotspot_timing.end_time);

    wifi_util_dbg_print(WIFI_CTRL,
        "HOTSPOT_TIMING: [connected] end_time = %ld sec %ld nsec\n",
        (long)g_hotspot_timing.end_time.tv_sec,
        (long)g_hotspot_timing.end_time.tv_nsec);

    connection_duration = hotspot_timing_elapsed_sec(&g_hotspot_timing.start_time,
                                   &g_hotspot_timing.end_time);

    wifi_util_info_print(WIFI_CTRL,
        "HOTSPOT_TIMING: [connected] Duration of RF failure = %.3f sec\n", connection_duration);

    get_formatted_time(tmp);
    snprintf(buff, MAX_BUFF_LEN, "%s WIFI_IGNITE_HOTSPOT_CONN_INFO: %u %s %.3f\n", tmp, vap_index, bssid_str, connection_duration);
    write_to_file(wifi_health_log, buff);
    memset(telemetry_buf, 0, MAX_TELEMETRY_BUFF_LEN);
    snprintf(telemetry_buf, MAX_TELEMETRY_BUFF_LEN, "%u %s %.3f", vap_index, bssid_str, connection_duration);
    get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_HOTSPOT_CONN_INFO", telemetry_buf);

    //Reset the target detection time once the enrollee connection established to hotspot
    memset(&g_hotspot_timing.target_detection_time, 0, sizeof(struct timespec));
}

/* ------------------------------------------------------------------ */
/* hotspot_timing_disconnected()                                        */
/* Called : process_ext_sta_conn_status() on disconnected event        */
/* ------------------------------------------------------------------ */
void hotspot_timing_disconnected(void)
{
    char tmp[MAX_STR_LEN] = { 0 };
    double session_duration = 0.00;
    char buff[MAX_BUFF_LEN] = { 0 };
    char telemetry_buf[MAX_TELEMETRY_BUFF_LEN] = { 0 };

    if (g_hotspot_timing.end_time.tv_sec != 0) {
        clock_gettime(CLOCK_MONOTONIC, &g_hotspot_timing.disconnection_time);

        wifi_util_dbg_print(WIFI_CTRL,
            "HOTSPOT_TIMING: [disconnected] disconnection_time = "
            "%ld sec %ld nsec\n",
            (long)g_hotspot_timing.disconnection_time.tv_sec,
            (long)g_hotspot_timing.disconnection_time.tv_nsec);

        get_formatted_time(tmp);
        session_duration = hotspot_timing_elapsed_sec(&g_hotspot_timing.end_time,
            &g_hotspot_timing.disconnection_time);
        wifi_util_info_print(WIFI_CTRL,
            "HOTSPOT_TIMING: [disconnected] "
            "Connection held for = %.3f sec\n",
            session_duration);
        snprintf(buff, sizeof(buff), "%s WIFI_IGNITE_HOTSPOT_SESSION_DURATION_SEC:%.3f\n", tmp,
            session_duration);
        write_to_file(wifi_health_log, buff);
        memset(telemetry_buf, 0, sizeof(telemetry_buf));
        snprintf(telemetry_buf, sizeof(telemetry_buf), "%.3f", session_duration);
        get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_HOTSPOT_SESSION_DURATION_SEC",
            telemetry_buf);
        /* Assign before clearing disconnection_time */
        g_hotspot_timing.start_time = g_hotspot_timing.disconnection_time;

        wifi_util_dbg_print(WIFI_CTRL,
            "HOTSPOT_TIMING: [disconnected] was connected – "
            "start_time reset to %ld sec for next attempt\n",
            (long)g_hotspot_timing.start_time.tv_sec);

        memset(&g_hotspot_timing.target_detection_time, 0, sizeof(struct timespec));
        memset(&g_hotspot_timing.end_time, 0, sizeof(struct timespec));
        memset(&g_hotspot_timing.disconnection_time, 0, sizeof(struct timespec));

    } else {
        /*
         * end_time == 0 → device never connected this attempt.
         * Log elapsed from current start_time.
         * Preserve start_time and target_detection_time for next attempt.
         */
        clock_gettime(CLOCK_MONOTONIC, &g_hotspot_timing.disconnection_time);

        wifi_util_info_print(WIFI_CTRL,
            "HOTSPOT_TIMING: [disconnected] disconnection_time = "
            "%ld sec %ld nsec\n",
            (long)g_hotspot_timing.disconnection_time.tv_sec,
            (long)g_hotspot_timing.disconnection_time.tv_nsec);

        wifi_util_info_print(WIFI_CTRL,
            "HOTSPOT_TIMING: [disconnected] "
            "Disconnected before connecting – elapsed = %.3f sec\n",
            hotspot_timing_elapsed_sec(&g_hotspot_timing.start_time,
                &g_hotspot_timing.disconnection_time));

        memset(&g_hotspot_timing.disconnection_time, 0, sizeof(struct timespec));
    }
}

/* Queues a WEI RFC bool the same way an rbus Set does, minus the round trip. */
static int wei_queue_bool(const char *dmpath, bool value)
{
    wei_rfc_field_update_t upd;
    int idx = wei_lookup_param(dmpath);

    if (idx < 0) {
        return -1;
    }
    memset(&upd, 0, sizeof(upd));
    upd.field_id = idx;
    upd.bval = value;
    wifi_util_info_print(WIFI_CTRL, "%s:%d queue %s=%d\n", __func__, __LINE__, dmpath, value);
    return (push_event_to_ctrl_queue(&upd, sizeof(upd), wifi_event_type_command,
                wifi_event_type_wei_rfc_config, NULL) == RETURN_OK) ? 0 : -1;
}

/* WEI publishes only the ignite status while this is set; T2 bundles stay off. */
static int wei_set_ignite_mode(bool enable)
{
    wei_rfc_dml_parameters_t *cfg = get_ctrl_wei_rfc_parameters();
    wei_rfc_field_update_t upd;

    /* Everything here goes via the ctrl queue, never an rbus Set: OneWifi owns
     * these elements and this runs inside the EndPoint.1.Enable set callback,
     * where rbus cannot dispatch a nested set until we return (times out rc=20). */
    if (enable != cfg->wei_enable && wei_queue_bool(WEI_MEASUREMENT_RFC, enable) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d unable to set WEI enable to %d\n", __func__,
            __LINE__, enable);
        return -1;
    }
    /* wei_compute_rfc_mask() only reaches the IGNITE bit when wei_enable is set,
     * and WEI only scores when the LQ pillar is on, so ignite needs both. */
    if (enable != (cfg->lq.home_enable || cfg->lq.client_enable) &&
        wei_queue_bool(WEI_LQ_CLIENT_ENABLE_DMPATH, enable) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d unable to set LQ to %d\n", __func__, __LINE__,
            enable);
        return -1;
    }

    g_wei_ignite_enable = enable;
    memset(&upd, 0, sizeof(upd));
    upd.field_id = -1;
    if (push_event_to_ctrl_queue(&upd, sizeof(upd), wifi_event_type_command,
            wifi_event_type_wei_rfc_config, NULL) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d unable to set ignite mode to %d\n", __func__,
            __LINE__, enable);
        return -1;
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d ignite mode set to %d\n", __func__, __LINE__, enable);
    return 0;
}



bus_error_t get_endpoint_enable(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    bus_error_t rc = bus_error_success;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return bus_error_general;
    }
    p_data->data_type = bus_data_type_boolean;
    p_data->raw_data.b = ctrl->rf_status_down;
    return rc;
}

bus_error_t set_endpoint_enable(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    bus_error_t rc = bus_error_success;
    bool rf_status = false;
    int wei_ret = -1;
    char tmp[MAX_STR_LEN] = {0};
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_rfc_dml_parameters_t *rfc_param = get_ctrl_rfc_parameters();
    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return bus_error_general;
    }

    if (p_data->data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid data input\n", __func__, __LINE__);
        return bus_error_general;
    }
    rf_status = p_data->raw_data.b;
    if (ctrl->rf_status_down == rf_status) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d RF-Status : %d and value to set are same\n", __func__, __LINE__, ctrl->rf_status_down);
        return rc;
    }
    ctrl->rf_status_down = rf_status;
    wifi_util_info_print(WIFI_CTRL, "%s:%d RF-Status : %d\n", __func__, __LINE__, ctrl->rf_status_down);
    get_formatted_time(tmp);
    start_station_vaps(false, rf_status);
    if (rf_status) {
        write_to_file(wifi_health_log, "\n%s WIFI_IGNITE_ENABLED:True\n", tmp);
        get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_ENABLED", "True");
        wifi_util_info_print(WIFI_CTRL, "IGNITE_RF_DOWN: Docsis disabled. Starting Station Vaps\n");
        wei_ret = wei_set_ignite_mode(true);
        if (wei_ret != 0) {
             wifi_util_info_print(WIFI_CTRL, "Not able to start WEI ret:%d\n",wei_ret);
            return bus_error_general;
        }
        wifi_global_config_t *global_cfg = get_wifidb_wifi_global_config();
        if (global_cfg != NULL &&
            global_cfg->global_parameters.ignite_link_quality_threshold > 0.0) {
            double threshold = global_cfg->global_parameters.ignite_link_quality_threshold;
            wifi_util_info_print(WIFI_CTRL,
                "%s:%d Applying ignite_link_quality_threshold=%f on EndPoint enable\n",
                __func__, __LINE__, threshold);

            linkquality_data_t *lq_data =
                (linkquality_data_t *)malloc(sizeof(linkquality_data_t));
            if (lq_data != NULL) {
                memset(lq_data, 0, sizeof(linkquality_data_t));
                lq_data->server_arg.threshold = threshold;
                apps_mgr_link_quality_event(&ctrl->apps_mgr, wifi_event_type_exec,
                    wifi_event_exec_link_param_reinit, lq_data, sizeof(linkquality_data_t));
            } else {
                wifi_util_error_print(WIFI_CTRL,
                    "%s:%d Failed to allocate linkquality_data_t\n", __func__, __LINE__);
            }
        }
    } else {

        write_to_file(wifi_health_log, "\n%s WIFI_IGNITE_ENABLED:False\n", tmp);
        get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_ENABLED", "False");
       wifi_util_info_print(WIFI_CTRL, "IGNITE_RF_DOWN: Docsis enabled. Stoping Station Vaps\n");
       wei_set_ignite_mode(false);
       //Stop station vaps
       stop_extender_vaps(WIFI_ALL_RADIO_INDICES);
        if (rfc_param->multiap_rfc) {
            apps_mgr_multiap_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_start, NULL, 0);
        }
    }

    return rc;

}

int stats_bus_publish(wifi_ctrl_t *ctrl, void *stats_data)
{
    webconfig_subdoc_data_t *data;
    int rc;
    bus_error_t status;
    char eventName[MAX_EVENT_NAME_SIZE] = { 0 };
    webconfig_subdoc_type_t subdoc_type;
    time_t response_time;
    raw_data_t rdata;

    wifi_provider_response_t *response = (wifi_provider_response_t *)stats_data;

    switch (response->data_type) {
    case mon_stats_type_radio_channel_stats:
    case mon_stats_type_neighbor_stats:
    case mon_stats_type_associated_device_stats:
    case mon_stats_type_radio_diagnostic_stats:
    case mon_stats_type_radio_temperature:
        data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));

        if (data == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Error in allocation memory\n", __func__,
                __LINE__);
            return RETURN_ERR;
        }

        memset(data, '\0', sizeof(webconfig_subdoc_data_t));
        data->u.decoded.collect_stats.stats = (struct wifi_provider_response_t *)malloc(
            sizeof(wifi_provider_response_t));

        if (data->u.decoded.collect_stats.stats == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Error in allocating memory\n", __func__,
                __LINE__);
            free(data);
            return RETURN_ERR;
        }

        (void)time(&response_time);
        response->response_time = response_time;

        memcpy(data->u.decoded.collect_stats.stats, response, sizeof(wifi_provider_response_t));

        rc = get_subdoc_type(response, &subdoc_type, eventName);
        if (rc != 0) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Error in getting subdoc type\n", __func__,
                __LINE__);
            free(data->u.decoded.collect_stats.stats);
            free(data);
            return RETURN_ERR;
        }

        wifi_util_dbg_print(WIFI_CTRL, "%s:%d subdoc_type is %d and eventName is %s at %ld\n",
            __func__, __LINE__, subdoc_type, eventName, response->response_time);
        if (webconfig_encode(&ctrl->webconfig, data, subdoc_type) != webconfig_error_none) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Error in encoding radio stats\n", __func__,
                __LINE__);
            free(data->u.decoded.collect_stats.stats);
            free(data);
            return RETURN_ERR;
        }

        memset(&rdata, 0, sizeof(raw_data_t));
        rdata.data_type = bus_data_type_string;
        rdata.raw_data.bytes = (void *)data->u.encoded.raw;

        status = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, eventName, &rdata);
        if (status != bus_error_success) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_event_publish_fn Event failed %d\n",
                __func__, __LINE__, status);
            free(data->u.decoded.collect_stats.stats);
            free(data);
            return RETURN_ERR;
        }
        free(data->u.decoded.collect_stats.stats);
        free(data);
        break;
    default:
        wifi_util_error_print(WIFI_CTRL, "Invalid stats\n");
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int webconfig_client_notify_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_encoded_data_t *data)
{
    bus_error_t rc;
    raw_data_t rdata;

    memset(&rdata, 0, sizeof(raw_data_t));
    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)data->raw;

    rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, WIFI_WEBCONFIG_GET_ASSOC,
        &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn event failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int webconfig_null_subdoc_notify_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_encoded_data_t *data)
{
    bus_error_t rc;
    raw_data_t rdata;

    memset(&rdata, 0, sizeof(raw_data_t));
    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)data->raw;

    rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, WIFI_WEBCONFIG_GET_NULL_SUBDOC,
        &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn event failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int notify_associated_entries(wifi_ctrl_t *ctrl, int ap_index, ULONG new_count, ULONG old_count)
{
    bus_error_t rc;
    char str[2048];
    memset(str, 0, 2048);

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    snprintf(str, sizeof(str),
        "Device.WiFi.AccessPoint.%d.AssociatedDeviceNumberOfEntries,%d,%lu,%lu,%d", ap_index + 1, 0,
        new_count, old_count, 2);
    wifi_util_info_print(WIFI_CTRL, "%s:%d: Sending Notification for str:%s \n", __func__, __LINE__, str);
    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_NOTIFY_SYNC_COMPONENT,
        str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int notify_force_disassociation(wifi_ctrl_t *ctrl, int ap_index, char *threshold,
    mac_addr_str_t mac, int threshold_val, int client_val)
{
    bus_error_t rc;
    char str[2048];
    wifi_vap_info_t *vap_info = NULL;
    memset(str, 0, 2048);

    vap_info = getVapInfo(ap_index);

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    snprintf(str, sizeof(str), "%d,%s,%s,%d,%d", (ap_index + 1), threshold, mac, threshold_val,
        client_val);

    if (vap_info != NULL) {
        strncpy(vap_info->u.bss_info.postassoc.client_force_disassoc_info, str,
            sizeof(vap_info->u.bss_info.postassoc.client_force_disassoc_info));
    }

    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_NOTIFY_FORCE_DISASSOCIATION,
        str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int notify_deny_association(wifi_ctrl_t *ctrl, int ap_index, char *threshold, mac_addr_str_t mac,
    int threshold_val, int client_val)
{
    bus_error_t rc;
    char str[2048];
    wifi_vap_info_t *vap_info = NULL;

    memset(str, 0, 2048);

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    vap_info = getVapInfo(ap_index);

    snprintf(str, sizeof(str), "%d,%s,%s,%d,%d", (ap_index + 1), threshold, mac, threshold_val,
        client_val);

    if (vap_info != NULL) {
        strncpy(vap_info->u.bss_info.preassoc.client_deny_assoc_info, str,
            sizeof(vap_info->u.bss_info.preassoc.client_deny_assoc_info));
    }

    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_NOTIFY_DENY_ASSOCIATION, str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int notify_hotspot(wifi_ctrl_t *ctrl, assoc_dev_data_t *assoc_device)
{
    bus_error_t rc;
    char str[2048];
    mac_addr_str_t mac_str;
    memset(str, 0, 2048);

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    to_mac_str(assoc_device->dev_stats.cli_MACAddress, mac_str);
    snprintf(str, sizeof(str), "%d|%d|%d|%s", assoc_device->dev_stats.cli_Active,
        assoc_device->ap_index + 1, assoc_device->dev_stats.cli_RSSI, mac_str);

    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_HOTSPOT_NOTIFY, str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

static int notify_LM_Lite_host(wifi_ctrl_t *ctrl, LM_wifi_host_t *host, bool sync)
{
    bus_error_t rc;
    char str[2048];

    memset(str, 0, 2048);
#ifndef CONFIG_MLO_ENABLED_NOTIFY_LM_LITE
    snprintf(str, sizeof(str), "%s,%s,%s,%s,%d", (char *)host->phyAddr,
        ('\0' != host->AssociatedDevice[0]) ?
            (char *)host->AssociatedDevice :
            "NULL",
        ('\0' != host->ssid[0]) ? (char *)host->ssid : "NULL",
        (char *)host->RSSI, (host->Status == TRUE) ? 1 : 0);
#else /*CONFIG_MLO_ENABLED_NOTIFY_LM_LITE*/
    snprintf(str, sizeof(str), "%s,[%s],[%s],[%s],%d,%d", (char *)host->phyAddr,
        ('\0' != host->AssociatedDevice[0]) ?
            (char *)host->AssociatedDevice :
            "NULL",
        ('\0' != host->ssid[0]) ? (char *)host->ssid : "NULL",
        (char *)host->RSSI, (host->Status == TRUE) ? 1 : 0, host->mld_sta);
#endif /*CONFIG_MLO_ENABLED_NOTIFY_LM_LITE*/
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: msg: %s\n", __func__, __LINE__, str);
    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_LMLITE_NOTIFY, str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: Write Failed %d\n", __func__, __LINE__,
            rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int notify_LM_Lite(wifi_ctrl_t *ctrl, LM_wifi_hosts_t *phosts, bool sync)
{
    int itr;

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (sync) {
        if (notify_LM_Lite_host(ctrl, &phosts->host[0], sync) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to notify LM Lite for host %s\n",
                __func__, __LINE__, phosts->host[0].phyAddr);
            return RETURN_ERR;
        }
    } else {
        for (itr = 0; itr < phosts->count; itr++) {
            if (notify_LM_Lite_host(ctrl, &phosts->host[itr], sync) != RETURN_OK) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to notify LM Lite for host %s itr: %d\n",
                    __func__, __LINE__, phosts->host[itr].phyAddr, itr);
                return RETURN_ERR;
            }
        }
    }
    return RETURN_OK;
}

int tcm_notify_deny_association(wifi_ctrl_t *ctrl, int ap_index, mac_addr_str_t mac,
    double threshold_val, double snr_gradient, char *exp_weight, int timeout,
    int min_num_mgmt_frames, int current_mgmt_frames, int reason)
{
    bus_error_t rc;
    char str[64];
    wifi_vap_info_t *vap_info = NULL;

    memset(str, 0, 64);

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    vap_info = getVapInfo(ap_index);

    snprintf(str, sizeof(str), "%d,%lf,%lf,%s,%d,%d,%d,%s,%d", (ap_index + 1), threshold_val,
        snr_gradient, exp_weight, timeout, min_num_mgmt_frames, current_mgmt_frames, mac, reason);

    if (vap_info != NULL) {
        strncpy(vap_info->u.bss_info.preassoc.tcm_client_deny_assoc_info, str,
            sizeof(vap_info->u.bss_info.preassoc.tcm_client_deny_assoc_info));
    }

    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_NOTIFY_DENY_TCM_ASSOCIATION,
        str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int interop_notify_deny_association(int ap_index, mac_addr_str_t src_mac,
 mac_addr_str_t ap_mac, int type, int status, int ap)
{
    char str[64];
    memset(str, 0, 64);
   wifi_vap_info_t *vap_info = NULL;
   vap_info = getVapInfo(ap_index);
   snprintf(str, sizeof(str), "%d,%s,%s,%d,%d,%d", (ap_index + 1), src_mac, ap_mac, type, status, ap);

   if (vap_info != NULL) {
        strncpy(vap_info->u.bss_info.interop_info, str,
            sizeof(vap_info->u.bss_info.interop_info));
   }
    wifi_util_info_print(WIFI_CTRL, "%s:%d: Harsha interop details %s \n", __func__, __LINE__, str);
    return RETURN_OK;
}


int notify_wifi_sec_mode_enabled(wifi_ctrl_t *ctrl, int ap_index, char *old_mode, char *new_mode) {
    bus_error_t rc;
    char str[2048];
    memset(str, 0, sizeof(str));

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    snprintf(str, sizeof(str),"Device.WiFi.AccessPoint.%d.Security.ModeEnabled,16,%s,%s,2",(ap_index + 1), new_mode, old_mode);

    wifi_util_info_print(WIFI_CTRL, "%s:%d: sending str %s as notification to WIFI_NOTIFY_SYNC_COMPONENT\n", __func__, __LINE__, str);
    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_NOTIFY_SYNC_COMPONENT, str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int notify_repurposed_vap_param(wifi_ctrl_t *ctrl, const char *name, bool value)
{
    bus_error_t rc;
    char str[128];

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    snprintf(str, sizeof(str), "%s,16,%s,%s,3", name, value ? "true" : "false",
        value ? "false" : "true");

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: sending str %s as notification to "
        "WIFI_NOTIFY_SYNC_COMPONENT\n", __func__, __LINE__, str);
    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle, WIFI_NOTIFY_SYNC_COMPONENT, str);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int webconfig_bus_apply_for_dml_thread_update(wifi_ctrl_t *ctrl,
    webconfig_subdoc_encoded_data_t *data)
{
    bus_error_t rc;
    raw_data_t rdata;

    memset(&rdata, 0, sizeof(raw_data_t));
    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)data->raw;
    rdata.raw_data_len = strlen(data->raw) + 1;

    rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, WIFI_WEBCONFIG_INIT_DML_DATA,
        &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn Event failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

int webconfig_bus_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_encoded_data_t *data)
{
    bus_error_t rc;
    raw_data_t rdata;

    memset(&rdata, 0, sizeof(raw_data_t));
    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)data->raw;
    rdata.raw_data_len = strlen(data->raw) + 1;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d:bus_event_publish_fn WIFI_WEBCONFIG_DOC_DATA_NORTH initiated\n", __func__,
            __LINE__);

    rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, WIFI_WEBCONFIG_DOC_DATA_NORTH,
        &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn Event failed %d\n", __func__,
            __LINE__, rc);

        return RETURN_ERR;
    }

    return RETURN_OK;
}

int get_managed_guest_bridge(char *brval, unsigned long length, int radio_index)
{
    bus_error_t rc;
    char *token = NULL;
    char *brname;
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    raw_data_t data;
    memset(&data, 0, sizeof(raw_data_t));
    char str[32];
    memset(str, 0, sizeof(str));
    snprintf(str, sizeof(str), "Device.LAN.Bridge.%d.Name", radio_index + 1);
    rc = get_bus_descriptor()->bus_data_get_fn(&g_wifi_mgr->ctrl.handle, str, &data);
    if (data.data_type != bus_data_type_string) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d '%s' bus_data_get_fn failed with data_type:0x%x, rc:%d\n", __func__, __LINE__,
            str, data.data_type, rc);
        get_bus_descriptor()->bus_data_free_fn(&data);
        return rc;
    }

    if (rc == bus_error_success) {
        brname = (char *)data.raw_data.bytes;
        wifi_util_info_print(WIFI_CTRL,"%s:%d Managed_wifi bridge name is %s\n",__func__,__LINE__,brname);
        token = strrchr(brname, ':');
        if (token) {
            snprintf(brval, length, "%s", token + 1);
        } else {
            snprintf(brval, length, "%s", brname); 
        }
        wifi_util_info_print(WIFI_CTRL, "%s:%d Managed_wifi bridge val is %s\n",__func__,__LINE__,brval);
        get_bus_descriptor()->bus_data_free_fn(&data);
        return RETURN_OK;
    }
    /* Just in case if 'rc' value is not handled  correctly */
    get_bus_descriptor()->bus_data_free_fn(&data);
    return RETURN_ERR;
}

int set_managed_guest_interfaces(char *interface_name, int radio_index)
{
    bus_error_t rc;
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    char str[48];
    memset(str, 0, sizeof(str));
    snprintf(str, sizeof(str), "Device.LAN.Bridge.%d.WiFiInterfaces", radio_index + 1);
    rc = get_bus_descriptor()->bus_set_string_fn(&g_wifi_mgr->ctrl.handle, str, interface_name);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "Failed to set %s with %s \n", str, interface_name);
        return RETURN_ERR;
    } else {
        wifi_util_dbg_print(WIFI_CTRL, "Successfuly set %s with %s \n", str, interface_name);
    }
    return RETURN_OK;
}

bus_error_t webconfig_init_data_get_subdoc(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    webconfig_subdoc_data_t *data = NULL;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    unsigned int num_of_radios = getNumberRadios();
#define MAX_ACSD_SYNC_TIME_WAIT 12
    static int sync_retries = 0;

    if (!ctrl->ctrl_initialized) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Ctrl not initialized skip request.\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_operation;
    }
    
    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d:Failed to allocate memory\n", __FUNCTION__, __LINE__);
        return bus_error_out_of_resources;
    }
    
    if (ctrl->network_mode == rdk_dev_mode_type_gw ||
        ctrl->network_mode == rdk_dev_mode_type_em_colocated_node) {
        if ((sync_retries < MAX_ACSD_SYNC_TIME_WAIT)) {
            if ((is_acs_channel_updated(num_of_radios) == false) ||
                (check_wifi_radio_sched_timeout_active_status(ctrl) == true)) {
                sync_retries++;
                wifi_util_info_print(WIFI_CTRL,
                    "%s:%d: sync_retries=%d wifidb and global radio config not updated\n",
                    __FUNCTION__, __LINE__, sync_retries);
                free(data);
                data = NULL;
                return bus_error_invalid_operation;
            }
        }

        if((ctrl->rf_status_down == true) && !is_sta_set) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d: station is in configuring state\n", __FUNCTION__, __LINE__);
            return bus_error_invalid_operation;
        }
        wifi_util_info_print(WIFI_CTRL,
            "%s:%d: sync_retries=%d wifidb and global radio config updated\n", __FUNCTION__,
            __LINE__, sync_retries);
        for (unsigned int index = 0; index < num_of_radios; index++) {
            if (ctrl->acs_pending[index] == true) {
                ctrl->acs_pending[index] = false;
            }
        }
        sync_retries = MAX_ACSD_SYNC_TIME_WAIT;
        memset(data, 0, sizeof(webconfig_subdoc_data_t));
        memcpy((unsigned char *)&data->u.decoded.radios, (unsigned char *)&mgr->radio_config,
            num_of_radios * sizeof(rdk_wifi_radio_t));
	    memcpy((unsigned char *)&data->u.decoded.config, (unsigned char *)&mgr->global_config,
			sizeof(wifi_global_config_t));
        memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
            sizeof(wifi_hal_capability_t));
        data->u.decoded.num_radios = num_of_radios;
        // tell webconfig to encode
	    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_dml) != webconfig_error_none) {
	        wifi_util_error_print(WIFI_CTRL, "%s:%d webconfig encode failed\n", __func__, __LINE__);
	        free(data);
	        data = NULL;
	        return bus_error_general;
	    }

        uint32_t str_size = (strlen(data->u.encoded.raw) + 1);
        p_data->data_type = bus_data_type_string;
        p_data->raw_data.bytes = malloc(str_size);
        if (p_data->raw_data.bytes == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, str_size);
            free(data);
            data = NULL;
            return bus_error_out_of_resources;
        }
        strncpy((char *)p_data->raw_data.bytes, data->u.encoded.raw, str_size);
        p_data->raw_data_len = str_size;

        webconfig_data_free(data);
    } else if (ctrl->network_mode == rdk_dev_mode_type_ext ||
        ctrl->network_mode == rdk_dev_mode_type_em_node) {
        if (check_wifi_radio_sched_timeout_active_status(ctrl) == true) {
            wifi_util_dbg_print(WIFI_CTRL, "%s wifidb and cache are not synced!\n", __FUNCTION__);
            free(data);
            data = NULL;
            return bus_error_invalid_operation;
        }
        memset(data, 0, sizeof(webconfig_subdoc_data_t));
        memcpy((unsigned char *)&data->u.decoded.radios, (unsigned char *)&mgr->radio_config,
            num_of_radios * sizeof(rdk_wifi_radio_t));
        memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
            sizeof(wifi_hal_capability_t));
        data->u.decoded.num_radios = num_of_radios;
        // tell webconfig to encode
	if (ctrl->dev_type != dev_subtype_pod) {
		memcpy((unsigned char *)&data->u.decoded.config, (unsigned char *)&mgr->global_config,
				sizeof(wifi_global_config_t));
		if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_dml) != webconfig_error_none) {
			wifi_util_error_print(WIFI_CTRL, "%s:%d webconfig encode failed\n", __func__, __LINE__);
			free(data);
			data = NULL;
			return bus_error_general;
		}
	} else {
		if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_mesh_sta) != webconfig_error_none) {
			wifi_util_error_print(WIFI_CTRL, "%s:%d webconfig encode failed\n", __func__, __LINE__);
			free(data);
			data = NULL;
			return bus_error_general;
		}
	}

        uint32_t str_size = (strlen(data->u.encoded.raw) + 1);
        p_data->data_type = bus_data_type_string;
        p_data->raw_data.bytes = malloc(str_size);
        if (p_data->raw_data.bytes == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, str_size);
            free(data);
            data = NULL;
            return bus_error_out_of_resources;
        }
        strncpy((char *)p_data->raw_data.bytes, data->u.encoded.raw, str_size);
        p_data->raw_data_len = str_size;

        webconfig_data_free(data);
    }

    free(data);
    data = NULL;
    return bus_error_success;
}

bus_error_t webconfig_get_dml_subdoc(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    webconfig_subdoc_data_t *data = NULL;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    int vap_index;
    wifi_back_haul_sta_t *sta_info;
    wifi_platform_property_t *wifi_prop = &((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop;
    mac_address_t zero_mac;
    char ifname[100] = {0};
    int ret = 0;
    mac_addr_str_t mac_str;

    memset(zero_mac, 0, sizeof(mac_address_t));
    /*
      In case of Easymesh mode few checks should be done before the dml subdoc is sent.
       1) Check al_mac address is non-zero and colocated_mode is either 0 or 1. If any of
          them incorrect, return bus_error.
       2) If colocated_mode is 0 then check whether configured al_mac has a valid interface
          and if it is a interface in interface map should be a sta interface and should be
          in connected state.
    */
    if (ctrl->network_mode == rdk_dev_mode_type_em_node ||
        ctrl->network_mode == rdk_dev_mode_type_em_colocated_node) {
        /* check 1 */
        if (memcmp(wifi_prop->al_1905_mac, zero_mac, sizeof(mac_address_t)) == 0 ||
            wifi_prop->colocated_mode == -1) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d FATAL Error al_mac:%s or colocated_mode:%d incorrect\n", __func__, __LINE__,
                to_mac_str(wifi_prop->al_1905_mac, mac_str), wifi_prop->colocated_mode);
            return bus_error_access_not_allowed;
        }
        /* check 2 */
        if (wifi_prop->colocated_mode == 0) {
            /* colocated_mode 0 check ifname is sta and connected*/
            ret = interfacename_from_mac((const mac_address_t *)wifi_prop->al_1905_mac, ifname);
            if (ret != 0) {
                wifi_util_error_print(WIFI_CTRL,
                    "%s:%d FATAL Error Interface not found for al_mac:%s\n", __func__, __LINE__,
                    to_mac_str(wifi_prop->al_1905_mac, mac_str));
                return bus_error_access_not_allowed;
            }
            vap_index = convert_ifname_to_vap_index(wifi_prop, ifname);
            if (vap_index != -1) {
                sta_info = get_wifi_object_sta_parameter(vap_index);
                if (sta_info == NULL) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d Error backhaul interface:%s(Idx: %d, Ptr: %p) is not sta interface",
                        __func__, __LINE__, ifname, vap_index, sta_info);
                    return bus_error_access_not_allowed;
                }
            } else {
                /* check the interface name before treating it as error */
                if (strncmp(ifname, "eth", strlen("eth")) != 0 &&
                    strncmp(ifname, "lo", strlen("lo")) != 0) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d Error ifname:%s is not ethernet or loopback interface.\n", __func__,
                        __LINE__, ifname);
                    return bus_error_access_not_allowed;
                }
            }
        }
    }

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d:Failed to allocate memory\n", __FUNCTION__, __LINE__);
        return bus_error_out_of_resources;
    }

    memset(data, 0, sizeof(webconfig_subdoc_data_t));
    memcpy((unsigned char *)&data->u.decoded.radios, (unsigned char *)&mgr->radio_config,
        getNumberRadios() * sizeof(rdk_wifi_radio_t));
    memcpy((unsigned char *)&data->u.decoded.config, (unsigned char *)&mgr->global_config,
        sizeof(wifi_global_config_t));
    memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
        sizeof(wifi_hal_capability_t));
    data->u.decoded.num_radios = getNumberRadios();
    // tell webconfig to encode
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_dml) !=
        webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d webconfig encode failed\n", __func__, __LINE__);
        free(data);
        data = NULL;
        return bus_error_general;
    }

    uint32_t str_size = strlen(data->u.encoded.raw) + 1;
    p_data->data_type = bus_data_type_string;
    p_data->raw_data.bytes = malloc(str_size);
    if (p_data->raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d memory allocation is failed:%d\r\n", __func__,
            __LINE__, str_size);
        free(data);
        data = NULL;
        return bus_error_out_of_resources;
    }
    strncpy(p_data->raw_data.bytes, data->u.encoded.raw, str_size);
    p_data->raw_data_len = str_size;

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return bus_error_success;
}

bus_error_t get_endpoint_status(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int index, vap_index = 0, i = 0, no_of_radio = 0,str_size = 0 ;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_vap_info_map_t *vap_map;
    bool connected = false;
    char status[32] = "";

    if (event_name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }
    no_of_radio = getNumberRadios();
    for(index = 0 ; index < no_of_radio ;index++)
    {
        vap_map = &mgr->radio_config[index].vaps.vap_map;
        vap_index = get_sta_vap_index_for_radio(&mgr->hal_cap.wifi_prop, index);
        for (i = 0; i < vap_map->num_vaps; i++) {
            if (vap_map->vap_array[i].vap_index == vap_index &&vap_map->vap_array[i].u.sta_info.conn_status == wifi_connection_status_connected ) {
                wifi_util_info_print(WIFI_CTRL,"%s:%d connected vap_index=%d\n",__func__,__LINE__,i);
                connected = true;
                break;
            }
        }
    }
    if (connected) {
        wifi_util_info_print(WIFI_CTRL,"Station is connected. Setting Up\n");
        snprintf(status,sizeof(status),"Up");
    } else {
        wifi_util_info_print(WIFI_CTRL,"Station is not connected. Setting Down\n");
        snprintf(status,sizeof(status),"Down");
   }
   str_size = strlen(status) + 1;
   p_data->data_type = bus_data_type_string;
   p_data->raw_data.bytes = malloc(str_size);
   if (p_data->raw_data.bytes == NULL) {
       wifi_util_error_print(WIFI_CTRL,"%s:%d Memory allocation failed:%d\r\n",__func__, __LINE__, str_size);
       return bus_error_out_of_resources;
    }
    strncpy((char *)p_data->raw_data.bytes, status, str_size);
    p_data->raw_data_len = str_size;

    return bus_error_success;
}

bus_error_t publish_endpoint_status(wifi_ctrl_t *ctrl, int connection_status)
{
    char name[MAX_STR_LEN] = { '\0' };
    bus_error_t rc = bus_error_success;
    wifi_util_info_print(WIFI_CTRL, "%s:%d Connection status updated as %d\n", __func__, __LINE__,
        connection_status);
    raw_data_t data;
    snprintf(name, MAX_STR_LEN, WIFI_ENDPOINT_CONNECT_STATUS);
    memset(&data, 0, sizeof(raw_data_t));
    data.data_type = bus_data_type_string;
    data.raw_data.bytes = malloc(MAX_STATUS_LEN);
    if (data.raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory\n",
                          __func__, __LINE__);
        return bus_error_out_of_resources;
    }
    data.raw_data_len = MAX_STATUS_LEN;
    memset(data.raw_data.bytes, '\0', MAX_STATUS_LEN);
    if (connection_status == 2) { // connected state
        strncpy((char *)data.raw_data.bytes, "Up", MAX_STATUS_LEN);
    } else if ((connection_status == 1) ||
        (connection_status == 3)) { // disconnected  or AP not found state
        strncpy((char *)data.raw_data.bytes, "Down", MAX_STATUS_LEN);
    }
    rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, name, &data);
    if (rc != bus_error_success) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn(): Event failed\n", __func__,
            __LINE__);
    }
    if (data.raw_data.bytes) {
        free(data.raw_data.bytes);
        data.raw_data.bytes = NULL;
    }
    return rc;
}
int publish_endpoint_enable(void)
{
    char name[MAX_STR_LEN] = { '\0' };
    bus_error_t rc = bus_error_success;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    raw_data_t data;

    if ((mgr == NULL) || (ctrl == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return bus_error_invalid_operation;
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d publish_endpoint_enable value=%d\n", __func__, __LINE__, ctrl->rf_status_down);
    snprintf(name,MAX_STR_LEN, WIFI_ENDPOINT_ENABLE_CHECK);
    memset(&data, 0, sizeof(raw_data_t));
    data.data_type = bus_data_type_boolean;
    data.raw_data.b = ctrl->rf_status_down;
    rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, name, &data);
    if (rc != bus_error_success) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn(): Event failed\n", __func__, __LINE__);
        return RETURN_ERR;
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d Endpoint Enable publish  successful\n", __func__, __LINE__);
    }
    return RETURN_OK;
}

bus_error_t webconfig_set_subdoc(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    char *pTmp = NULL;

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_string) || (pTmp == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d wrong data_type::%d\n", __func__,
            __LINE__, p_data->data_type);
        return bus_error_invalid_input;
    }

    push_event_to_ctrl_queue((cJSON *)pTmp, (strlen(pTmp) + 1), wifi_event_type_webconfig,
        wifi_event_webconfig_set_data_ovsm, NULL);

    return bus_error_success;
}

static void MarkerListConfigHandler (char *event_name, bus_data_prop_t *p_data, void *userData)
{
    wifi_event_subtype_t list_type;
    (void)userData;
    const char *pTmp = NULL;

    if (strcmp(event_name, WIFI_NORMALIZED_RSSI_LIST) == 0) {
        list_type = wifi_event_type_normalized_rssi;

    } else if (strcmp(event_name, WIFI_SNR_LIST) == 0) {
        list_type = wifi_event_type_snr;

    } else if (strcmp(event_name, WIFI_CLI_STAT_LIST) == 0) {
        list_type = wifi_event_type_cli_stat;

    } else if (strcmp(event_name, WIFI_TxRx_RATE_LIST) == 0) {
        list_type = wifi_event_type_txrx_rate;

    } else {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Invalid Event Received %s", __func__, __LINE__,
            event_name);
        return;
    }

    pTmp = (char *)p_data->value.raw_data.bytes;
    if ((p_data->value.data_type != bus_data_type_string) || (pTmp == NULL)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Invalid Received:%s data type:%x",
                __func__, __LINE__, event_name, p_data->value.data_type);
        return;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: telemetry type:%d value:%s\n", __func__, __LINE__,
        list_type, pTmp);
    push_event_to_ctrl_queue(pTmp, (strlen(pTmp) + 1), wifi_event_type_command, list_type, NULL);
}

#if defined(GATEWAY_FAILOVER_SUPPORTED)
static void activeGatewayCheckHandler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    bool other_gateway_present = false;

    if(strcmp(event_name, WIFI_ACTIVE_GATEWAY_CHECK) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid Event Received %s", __func__, __LINE__, event_name);
        return;
    } else if (p_data->value.data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid Received:%s data type:%x",
                __func__, __LINE__, event_name, p_data->value.data_type);
        return;
    }

    other_gateway_present = p_data->value.raw_data.b;

    push_event_to_ctrl_queue(&other_gateway_present, sizeof(other_gateway_present),
        wifi_event_type_command, wifi_event_type_active_gw_check, NULL);
}
#endif

static void wan_failover_handler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    bool data_value = false;

    if(strcmp(event_name, WIFI_WAN_FAILOVER_TEST) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid Event Received %s",
                __func__, __LINE__, event_name);
        return;
    } else if (p_data->value.data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid Received:%s data type:%x",
                __func__, __LINE__, event_name, p_data->value.data_type);
        return;
    }

    data_value = p_data->value.raw_data.b;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: recv data:%d\r\n", __func__, __LINE__, data_value);
}
static void hotspotTunnelHandler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    char *pTmp;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Recvd Event\n",  __func__, __LINE__);

    if(strcmp(event_name, "TunnelStatus") != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Not Tunnel event, %s\n", __func__, __LINE__, event_name);
        return;
    } else if (p_data->value.data_type != bus_data_type_string) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid Received:%s data type:%x",
                __func__, __LINE__, event_name, p_data->value.data_type);
        return;
    }

    pTmp = (char *)p_data->value.raw_data.bytes;

    if (pTmp == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: wrong bus data recived for Event %s", __func__, __LINE__, event_name);
        return;
    }

    bool tunnel_status = false;
    if (strcmp(pTmp, "TUNNEL_UP") == 0) {
        tunnel_status = true;
    }

    wifi_event_subtype_t ces_t = tunnel_status ? wifi_event_type_xfinity_tunnel_up :
                                                 wifi_event_type_xfinity_tunnel_down;
    push_event_to_ctrl_queue(&tunnel_status, sizeof(tunnel_status), wifi_event_type_command, ces_t,
        NULL);
}

bus_error_t get_assoc_clients_data(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    webconfig_subdoc_data_t *data = NULL;
    assoc_dev_data_t *assoc_dev_data;
    int itr, itrj;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if ((mgr == NULL) || (ctrl == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return bus_error_invalid_operation;
    }

    for (itr = 0; itr < MAX_NUM_RADIOS; itr++) {
        for (itrj = 0; itrj < MAX_NUM_VAP_PER_RADIO; itrj++) {
            rdk_wifi_vap_info_t *rdk_vap_info = &mgr->radio_config[itr].vaps.rdk_vap_array[itrj];

            if (rdk_vap_info->associated_devices_lock == NULL) {
                continue;
            }
            pthread_mutex_lock(rdk_vap_info->associated_devices_lock);
            if (rdk_vap_info->associated_devices_map != NULL) {
                assoc_dev_data = hash_map_get_first(rdk_vap_info->associated_devices_map);
                while (assoc_dev_data != NULL) {
                    get_sta_stats_info(assoc_dev_data);
                    assoc_dev_data = hash_map_get_next(rdk_vap_info->associated_devices_map,
                        assoc_dev_data);
                }
            }
            pthread_mutex_unlock(rdk_vap_info->associated_devices_lock);
        }
    }

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d: Failed to allocate memory\n", __func__, __LINE__);
        return bus_error_out_of_resources;
    }
    memset(data, 0, sizeof(webconfig_subdoc_data_t));

    memcpy((unsigned char *)&data->u.decoded.radios, (unsigned char *)&mgr->radio_config,
        getNumberRadios() * sizeof(rdk_wifi_radio_t));
    memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
        sizeof(wifi_hal_capability_t));

    data->u.decoded.num_radios = getNumberRadios();
    data->u.decoded.assoclist_notifier_type = assoclist_notifier_full;
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_associated_clients) != webconfig_error_none) {
        webconfig_data_free(data);
        free(data);
        return bus_error_general;
    }

    uint32_t str_size = strlen(data->u.encoded.raw) + 1;
    p_data->data_type = bus_data_type_string;
    p_data->raw_data.bytes = malloc(str_size);
    if (p_data->raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
            __LINE__, str_size);
        free(data);
        data = NULL;
        return bus_error_out_of_resources;
    }
    strncpy((char *)p_data->raw_data.bytes, data->u.encoded.raw, str_size);
    p_data->raw_data_len = str_size;

    webconfig_data_free(data);
    free(data);
    data = NULL;

    return bus_error_success;
}

bus_error_t get_null_subdoc_data(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    webconfig_subdoc_data_t *data = NULL;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if ((mgr == NULL) || (ctrl == NULL) || (name == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s bus: bus property=%s\n", __FUNCTION__, name);

    if (strcmp(name, WIFI_WEBCONFIG_GET_NULL_SUBDOC) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s bus: bus property invalid '%s'\n", __FUNCTION__, name);
        return bus_error_invalid_input;
    }

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d: Failed to allocate memory\n", __func__, __LINE__);
        return bus_error_out_of_resources;
    }
    memset(data, 0, sizeof(webconfig_subdoc_data_t));

    memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
        sizeof(wifi_hal_capability_t));

    data->u.decoded.num_radios = getNumberRadios();
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_null) != webconfig_error_none) {
        webconfig_data_free(data);
        free(data);
        return bus_error_general;
    }

    uint32_t str_size = strlen(data->u.encoded.raw) + 1;
    p_data->data_type = bus_data_type_string;
    p_data->raw_data.bytes = malloc(str_size);
    if (p_data->raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
            __LINE__, str_size);
        free(data);
        data = NULL;
        return bus_error_out_of_resources;
    }
    strncpy(p_data->raw_data.bytes, data->u.encoded.raw, str_size);
    p_data->raw_data_len = str_size;

    webconfig_data_free(data);
    free(data);
    data = NULL;

    return bus_error_success;
}

bus_error_t get_sta_disconnection(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    if (name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    if (strcmp(name, WIFI_STA_TRIGGER_DISCONNECTION) == 0) {
        uint32_t output_data = 0;

        p_data->data_type = bus_data_type_uint32;
        p_data->raw_data.u32 = output_data;
        p_data->raw_data_len = sizeof(output_data);
    }

    return bus_error_success;
}

bus_error_t set_sta_disconnection(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int disconnection_type = 0;

    if (p_data->data_type != bus_data_type_uint32) {
       wifi_util_error_print(WIFI_CTRL,"%s:%d wrong bus data_type:%d\n", __func__, __LINE__, p_data->data_type);
       return bus_error_invalid_input;
    }

    disconnection_type = (unsigned int)p_data->raw_data.u32;

    // 0 - no action
    // 1 - disconnection
    // 2 - disconnection + ignore current radio on next scan
    wifi_util_dbg_print(WIFI_CTRL, "%s bus: bus set %d\n", __FUNCTION__, disconnection_type);
    push_event_to_ctrl_queue(&disconnection_type, sizeof(disconnection_type),
        wifi_event_type_command, wifi_event_type_trigger_disconnection, NULL);

    return bus_error_success;
}

bus_error_t set_kickassoc_command(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    char *pTmp;

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_string) || (pTmp == NULL)) {
       wifi_util_error_print(WIFI_CTRL,"%s:%d wrong bus data_type:%x\n", __func__, __LINE__, p_data->data_type);
       return bus_error_invalid_input;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s bus set string %s\n", __FUNCTION__, pTmp);
    push_event_to_ctrl_queue(pTmp, (strlen(pTmp) + 1), wifi_event_type_command,
        wifi_event_type_command_kick_assoc_devices, NULL);

    return bus_error_success;
}

bus_error_t set_wifiapi_command(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int len = 0;
    char *pTmp = NULL;

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_string) || (pTmp == NULL)) {
       wifi_util_error_print(WIFI_CTRL,"%s:%d wrong bus data_type:%x\n", __func__, __LINE__, p_data->data_type);
       return bus_error_invalid_input;
    }

    len = p_data->raw_data_len;
    wifi_util_dbg_print(WIFI_CTRL, "%s bus set string string=%s, len=%d\n", __FUNCTION__, pTmp,
        len);
    push_event_to_ctrl_queue((char *)pTmp, (strlen(pTmp) + 1), wifi_event_type_wifiapi,
        wifi_event_type_wifiapi_execution, NULL);

    return bus_error_success;
}

bus_error_t wifiapi_event_handler(char* eventName, bus_event_sub_action_t action, int32_t interval, bool* autoPublish)
{
    wifi_util_dbg_print(WIFI_CTRL,
        "%s:%d called: action=%s\n eventName=%s autoPublish:%d interval:%d\n", __func__, __LINE__,
        action == bus_event_action_subscribe ? "subscribe" : "unsubscribe", eventName, *autoPublish,
        interval);

    return bus_error_success;
}

bus_error_t hotspot_event_handler(char* eventName, bus_event_sub_action_t action, int32_t interval, bool* autoPublish)
{
    wifi_util_dbg_print(WIFI_CTRL,
        "%s:%d called: action=%s\n eventName=%s autoPublish:%d interval:%d\n", __func__, __LINE__,
        action == bus_event_action_subscribe ? "subscribe" : "unsubscribe", eventName, *autoPublish,
        interval);

    return bus_error_success;
}

int wifiapi_result_publish(void)
{
    bus_error_t rc;
    bus_error_t status = bus_error_success;
    /* Init with default string for case when wifiapi.result is NULL */
    char data[] = "Result is not available";
    raw_data_t rdata = {0};

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        status = bus_error_invalid_input;
        return status;
    }

    if (ctrl->wifiapi.result == NULL) {
        rdata.raw_data.bytes = data;
        rdata.raw_data_len = strlen(data);
    } else {
        rdata.raw_data.bytes = ctrl->wifiapi.result;
        rdata.raw_data_len = strlen(ctrl->wifiapi.result);
    }

    rdata.data_type = bus_data_type_string;

    rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, WIFI_BUS_WIFIAPI_RESULT, &rdata);

    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d bus_event_publish_fn %s failed: %d\n", __func__,
            __LINE__, WIFI_BUS_WIFIAPI_RESULT, rc);
    }
    return rc;
}

// Function used till the bus_data_get_fn invalid context issue is resolved
/* The function returns a pointer to allocated memory or NULL in case of error */
char *get_assoc_devices_blob()
{
    char *str = NULL;
    webconfig_subdoc_data_t *pdata = NULL;
    assoc_dev_data_t *assoc_dev_data;
    int itr, itrj;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if ((mgr == NULL) || (ctrl == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return NULL;
    }

    for (itr = 0; itr < MAX_NUM_RADIOS; itr++) {
        for (itrj = 0; itrj < MAX_NUM_VAP_PER_RADIO; itrj++) {
            rdk_wifi_vap_info_t *rdk_vap_info = &mgr->radio_config[itr].vaps.rdk_vap_array[itrj];

            if (rdk_vap_info->associated_devices_lock == NULL) {
                continue;
            }
            pthread_mutex_lock(rdk_vap_info->associated_devices_lock);
            if (rdk_vap_info->associated_devices_map != NULL) {
                assoc_dev_data = hash_map_get_first(rdk_vap_info->associated_devices_map);
                while (assoc_dev_data != NULL) {
                    get_sta_stats_info(assoc_dev_data);
                    assoc_dev_data = hash_map_get_next(rdk_vap_info->associated_devices_map,
                        assoc_dev_data);
                }
            }
            pthread_mutex_unlock(rdk_vap_info->associated_devices_lock);
        }
    }

    pdata = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (pdata == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to allocate memory.\n", __func__, __LINE__);
        return NULL;
    }
    memset(pdata, 0, sizeof(webconfig_subdoc_data_t));
    memcpy((unsigned char *)&pdata->u.decoded.radios, (unsigned char *)&mgr->radio_config,
        getNumberRadios() * sizeof(rdk_wifi_radio_t));
    memcpy((unsigned char *)&pdata->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
        sizeof(wifi_hal_capability_t));

    pdata->u.decoded.num_radios = getNumberRadios();
    pdata->u.decoded.assoclist_notifier_type = assoclist_notifier_full;

    if (webconfig_encode(&ctrl->webconfig, pdata, webconfig_subdoc_type_associated_clients) != webconfig_error_none) {
        webconfig_data_free(pdata);
        free(pdata);
        return NULL;
    }

    size_t len = strlen(pdata->u.encoded.raw);
    str = (char *)calloc(len + 1, sizeof(char));
    if (str == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to allocate memory.\n", __func__, __LINE__);
        free(pdata);
        return NULL;
    }

    memcpy(str, pdata->u.encoded.raw, len);
    str[len] = '\0';

    webconfig_data_free(pdata);
    free(pdata);

    return str;
}

bus_error_t get_acl_device_data(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    webconfig_subdoc_data_t *data = NULL;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if ((mgr == NULL) || (ctrl == NULL) || (name == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s bus property=%s\n", __FUNCTION__, name);

    if (strncmp(name, WIFI_WEBCONFIG_GET_ACL, strlen(WIFI_WEBCONFIG_GET_ACL) + 1) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s bus property invalid '%s'\n", __FUNCTION__, name);
        return bus_error_invalid_input;
    }

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d: Failed to allocate memory\n", __func__, __LINE__);
        return bus_error_out_of_resources;
    }
    memset(data, 0, sizeof(webconfig_subdoc_data_t));
    memcpy((unsigned char *)&data->u.decoded.radios, (unsigned char *)&mgr->radio_config,
        getNumberRadios() * sizeof(rdk_wifi_radio_t));
    memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
        sizeof(wifi_hal_capability_t));

    data->u.decoded.num_radios = getNumberRadios();

    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_mac_filter) ==
        webconfig_error_none) {

        uint32_t str_size = strlen(data->u.encoded.raw) + 1;
        p_data->data_type = bus_data_type_string;
        p_data->raw_data.bytes = malloc(str_size);
        if (p_data->raw_data.bytes == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, str_size);
            free(data);
            data = NULL;
            return bus_error_out_of_resources;
        }
        strncpy(p_data->raw_data.bytes, data->u.encoded.raw, str_size);
        p_data->raw_data_len = str_size;

        wifi_util_info_print(WIFI_DMCLI, "%s: ACL DML cache encoded successfully  \n",
            __FUNCTION__);
    } else {
        wifi_util_error_print(WIFI_DMCLI, "%s: ACL DML cache encode failed  \n", __FUNCTION__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;

    return bus_error_success;
}

extern void webconf_process_private_vap(const char *enb);
bus_error_t get_private_vap(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int len = 0;
    char *pTmp = NULL;

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_string) || (pTmp == NULL)) {
       wifi_util_error_print(WIFI_CTRL,"%s:%d wrong bus data_type:%x\n", __func__, __LINE__, p_data->data_type);
       return bus_error_invalid_input;
    }

    len = p_data->raw_data_len;
    wifi_util_dbg_print(WIFI_CTRL, "%s bus set string len=%d, str: \n%s\n", __FUNCTION__, len,
        pTmp);

    wifidb_print("%s:%d [Start] Current time:[%llu]\r\n", __func__, __LINE__,
        get_current_ms_time());
    webconf_process_private_vap(pTmp);

    return bus_error_success;
}
extern void webconf_process_home_vap(const char *enb);
bus_error_t get_home_vap(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    char *pTmp = NULL;

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_string) || (pTmp == NULL)) {
       wifi_util_error_print(WIFI_CTRL,"%s:%d wrong bus data_type:%x\n", __func__, __LINE__, p_data->data_type);
       return bus_error_invalid_input;
    }

    wifidb_print("%s:%d [Start] Current time:[%llu]\r\n", __func__, __LINE__,
        get_current_ms_time());
    webconf_process_home_vap(pTmp);

    return bus_error_success;
}

extern void webconf_process_ignitewifi(const char *enb);
bus_error_t get_ignitewifi(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    char *pTmp = NULL;

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_string) || (pTmp == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d wrong bus data_type:%x\n", __func__, __LINE__,
            p_data->data_type);
        return bus_error_invalid_input;
    }

    wifidb_print("%s:%d [Start] Current time:[%llu]\r\n", __func__, __LINE__,
        get_current_ms_time());
    webconf_process_ignitewifi(pTmp);

    return bus_error_success;
}

bus_error_t get_ignite_link_quality_threshold(char *event_name, raw_data_t *p_data,
    bus_user_data_t *user_data)
{
    (void)user_data;
    char str[64] = { 0 };
    unsigned int str_size = 0;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();

    if (event_name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    snprintf(str, sizeof(str), "%lf",
        mgr->global_config.global_parameters.ignite_link_quality_threshold);

    str_size = strlen(str) + 1;
    p_data->data_type = bus_data_type_string;
    p_data->raw_data.bytes = malloc(str_size);
    if (p_data->raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Memory allocation failed:%d\r\n", __func__,
            __LINE__, str_size);
        return bus_error_out_of_resources;
    }
    strncpy((char *)p_data->raw_data.bytes, str, str_size);
    p_data->raw_data_len = str_size;

    return bus_error_success;
}

bus_error_t set_ignite_link_quality_threshold(char *event_name, raw_data_t *p_data,
    bus_user_data_t *user_data)
{
    (void)user_data;
    char *pTmp = NULL;
    double threshold = 0.0;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    webconfig_subdoc_data_t *data = NULL;

    if (event_name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_string) || (pTmp == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d wrong bus data_type:%x\n", __func__, __LINE__,
            p_data->data_type);
        return bus_error_invalid_input;
    }

    threshold = strtod(pTmp, NULL);
    if (threshold < 0.0 || threshold > 1.0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d LinkQualityThreshold %f out of range [0.0, 1.0]\n",
            __func__, __LINE__, threshold);
        return bus_error_invalid_input;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d Setting ignite_link_quality_threshold=%f\n", __func__,
        __LINE__, threshold);

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d malloc failed\n", __func__, __LINE__);
        return bus_error_out_of_resources;
    }

    webconfig_init_subdoc_data(data);
    data->u.decoded.config.global_parameters.ignite_link_quality_threshold = threshold;

    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_wifi_config) !=
        webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to encode wifi_config subdoc\n", __func__,
            __LINE__);
        free(data);
        return bus_error_general;
    }

    push_event_to_ctrl_queue(data->u.encoded.raw, strlen(data->u.encoded.raw) + 1,
        wifi_event_type_webconfig, wifi_event_webconfig_set_data_webconfig, NULL);

    webconfig_data_free(data);
    free(data);

    return bus_error_success;
}

#if defined(RDKB_EXTENDER_ENABLED) || defined(WAN_FAILOVER_SUPPORTED)
static void deviceModeHandler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    int device_mode;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d recvd event:%s\n", __func__, __LINE__, event_name);

    if ((strcmp(event_name, WIFI_DEVICE_MODE) == 0) && (p_data->value.data_type == bus_data_type_uint32)) {
        device_mode = p_data->value.raw_data.u32;

        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: event:%s: value:%d\n", __func__, __LINE__,
            event_name, device_mode);
        push_event_to_ctrl_queue(&device_mode, sizeof(device_mode), wifi_event_type_command,
            wifi_event_type_device_network_mode, NULL);

    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Unsupported event:%s:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
    }
}
#endif

static void testDeviceModeHandler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    int device_mode = rdk_dev_mode_type_gw;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d recvd event:%s\n", __func__, __LINE__, event_name);

    if ((strcmp(event_name, TEST_WIFI_DEVICE_MODE) == 0) && (p_data->value.data_type == bus_data_type_uint32)) {
        device_mode = p_data->value.raw_data.u32;

        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: event:%s: value:%d\n", __func__, __LINE__,
            event_name, device_mode);
        push_event_to_ctrl_queue(&device_mode, sizeof(device_mode), wifi_event_type_command,
            wifi_event_type_device_network_mode, NULL);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Unsupported event:%s:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
    }
}

static void meshStatusHandler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
   (void)userData;
    bool mesh_status = false;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Recvd Event\n", __func__, __LINE__);

    if((strcmp(event_name, MESH_STATUS) != 0) || (p_data->value.data_type != bus_data_type_boolean)) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Invalid event received,%s:%x\n", __func__, __LINE__, event_name, p_data->value.data_type);
        return;
    }

    mesh_status = p_data->value.raw_data.b;

    push_event_to_ctrl_queue(&mesh_status, sizeof(mesh_status), wifi_event_type_command,
        wifi_event_type_command_mesh_status, NULL);
}

/* ============================================================
 * WEI RFC parameter provider (Device.X_RDKCENTRAL-COM_WEI.*)
 *
 * OneWifi now owns storage/persistence for every WEI RFC parameter in
 * Wifi_Wei_Rfc_Config; WEI only keeps a runtime cache fed by GET/subscribe.
 * A single descriptor table drives GET/SET for all pillar fields so adding
 * a new WEI RFC parameter only requires one new table row.
 * ============================================================ */
#define WEI_THRESHOLD_MAX 100

#define WEI_FIELD(path, ftype, member) \
    { (path), (ftype), offsetof(wei_rfc_dml_parameters_t, member), sizeof(((wei_rfc_dml_parameters_t *)0)->member) }

static wei_param_entry_t g_wei_param_table[] = {
    WEI_FIELD(WEI_MEASUREMENT_RFC,        FIELD_BOOL,   wei_enable),
    WEI_FIELD(WEI_LINK_QUALITY_FLAGS,     FIELD_UINT,   lq_meas_params_mask),
    WEI_FIELD(WEI_LINK_QUALITY_DURATION,  FIELD_UINT,   lq_meas_duration),

    WEI_FIELD(WEI_SC_HOME_ENABLE_DMPATH,          FIELD_BOOL,   sc.home_enable),
    WEI_FIELD(WEI_SC_HOME_THRESHOLD_DMPATH,       FIELD_UINT,   sc.home_threshold),
    WEI_FIELD(WEI_SC_HOME_DETAIL_ENABLE_DMPATH,   FIELD_BOOL,   sc.home_detail_enable),
    WEI_FIELD(WEI_SC_CLIENT_ENABLE_DMPATH,        FIELD_BOOL,   sc.client_enable),
    WEI_FIELD(WEI_SC_CLIENT_THRESHOLD_DMPATH,     FIELD_UINT,   sc.client_threshold),
    WEI_FIELD(WEI_SC_CLIENT_DETAIL_ENABLE_DMPATH, FIELD_BOOL,   sc.client_detail_enable),
    WEI_FIELD(WEI_SC_CLIENT_WHITELIST_DMPATH,     FIELD_STRING, sc.client_whitelist),

    WEI_FIELD(WEI_GC_HOME_ENABLE_DMPATH,          FIELD_BOOL,   gc.home_enable),
    WEI_FIELD(WEI_GC_HOME_THRESHOLD_DMPATH,       FIELD_UINT,   gc.home_threshold),
    WEI_FIELD(WEI_GC_HOME_DETAIL_ENABLE_DMPATH,   FIELD_BOOL,   gc.home_detail_enable),
    WEI_FIELD(WEI_GC_CLIENT_ENABLE_DMPATH,        FIELD_BOOL,   gc.client_enable),
    WEI_FIELD(WEI_GC_CLIENT_THRESHOLD_DMPATH,     FIELD_UINT,   gc.client_threshold),
    WEI_FIELD(WEI_GC_CLIENT_DETAIL_ENABLE_DMPATH, FIELD_BOOL,   gc.client_detail_enable),
    WEI_FIELD(WEI_GC_CLIENT_WHITELIST_DMPATH,     FIELD_STRING, gc.client_whitelist),

    WEI_FIELD(WEI_LQ_HOME_ENABLE_DMPATH,          FIELD_BOOL,   lq.home_enable),
    WEI_FIELD(WEI_LQ_HOME_THRESHOLD_DMPATH,       FIELD_UINT,   lq.home_threshold),
    WEI_FIELD(WEI_LQ_HOME_DETAIL_ENABLE_DMPATH,   FIELD_BOOL,   lq.home_detail_enable),
    WEI_FIELD(WEI_LQ_CLIENT_ENABLE_DMPATH,        FIELD_BOOL,   lq.client_enable),
    WEI_FIELD(WEI_LQ_CLIENT_THRESHOLD_DMPATH,     FIELD_UINT,   lq.client_threshold),
    WEI_FIELD(WEI_LQ_CLIENT_DETAIL_ENABLE_DMPATH, FIELD_BOOL,   lq.client_detail_enable),
    WEI_FIELD(WEI_LQ_CLIENT_WHITELIST_DMPATH,     FIELD_STRING, lq.client_whitelist),

    WEI_FIELD(WEI_DIAGNOSTIC_ENABLE_DMPATH,       FIELD_BOOL,   wei_diagnostic_enable),
};
#define WEI_PARAM_TABLE_COUNT (sizeof(g_wei_param_table) / sizeof(g_wei_param_table[0]))

static int wei_lookup_param(const char *name)
{
    if (!name) {
        return -1;
    }
    for (unsigned i = 0; i < WEI_PARAM_TABLE_COUNT; i++) {
        if (strcmp(g_wei_param_table[i].dmpath, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static bus_error_t wei_get_param(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    int idx = wei_lookup_param(name);
    if (idx < 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d unknown WEI RFC param %s\n", __func__, __LINE__,
            name ? name : "NULL");
        return bus_error_invalid_input;
    }

    wei_param_entry_t *e = &g_wei_param_table[idx];
    wei_rfc_dml_parameters_t *cfg = get_ctrl_wei_rfc_parameters();
    char *field = (char *)cfg + e->offset;

    switch (e->type) {
    case FIELD_BOOL:
        p_data->data_type = bus_data_type_boolean;
        p_data->raw_data.b = *(bool *)field;
        p_data->raw_data_len = sizeof(bool);
        break;
    case FIELD_UINT:
        p_data->data_type = bus_data_type_uint32;
        p_data->raw_data.u32 = *(uint32_t *)field;
        p_data->raw_data_len = sizeof(uint32_t);
        break;
    case FIELD_STRING: {
        uint32_t sz = (uint32_t)strlen(field) + 1;
        p_data->data_type = bus_data_type_string;
        p_data->raw_data.bytes = malloc(sz);
        if (p_data->raw_data.bytes == NULL) {
            return bus_error_out_of_resources;
        }
        memcpy(p_data->raw_data.bytes, field, sz);
        p_data->raw_data_len = sz;
        break;
    }
    }
    return bus_error_success;
}

static bus_error_t wei_set_param(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    int idx = wei_lookup_param(event_name);
    if (idx < 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d unknown WEI RFC param %s\n", __func__, __LINE__,
            event_name ? event_name : "NULL");
        return bus_error_invalid_input;
    }

    wei_param_entry_t *e = &g_wei_param_table[idx];
    wei_rfc_field_update_t upd;
    wei_rfc_update_completion_t completion;
    int queue_status;
    memset(&upd, 0, sizeof(upd));
    upd.field_id = idx;

    switch (e->type) {
    case FIELD_BOOL:
        if (p_data->data_type != bus_data_type_boolean) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d %s expects bool\n", __func__, __LINE__, event_name);
            return bus_error_invalid_input;
        }
        upd.bval = p_data->raw_data.b;
        break;
    case FIELD_UINT:
        if (p_data->data_type != bus_data_type_uint32) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d %s expects uint32\n", __func__, __LINE__, event_name);
            return bus_error_invalid_input;
        }
        if (strstr(event_name, ".Threshold") != NULL && p_data->raw_data.u32 > WEI_THRESHOLD_MAX) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d %s value %u exceeds max %d\n", __func__,
                __LINE__, event_name, p_data->raw_data.u32, WEI_THRESHOLD_MAX);
            return bus_error_invalid_input;
        }
        upd.uval = p_data->raw_data.u32;
        break;
    case FIELD_STRING:
        if (p_data->data_type != bus_data_type_string || p_data->raw_data.bytes == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d %s expects string\n", __func__, __LINE__, event_name);
            return bus_error_invalid_input;
        }
        snprintf(upd.sval, sizeof(upd.sval), "%s", (char *)p_data->raw_data.bytes);
        break;
    }

    memset(&completion, 0, sizeof(completion));
    pthread_mutex_init(&completion.lock, NULL);
    pthread_cond_init(&completion.cond, NULL);
    completion.status = -1;
    upd.completion = &completion;

    pthread_mutex_lock(&completion.lock);
    queue_status = push_event_to_ctrl_queue(&upd, sizeof(upd), wifi_event_type_command,
        wifi_event_type_wei_rfc_config, NULL);
    if (queue_status == RETURN_OK) {
        while (!completion.done) {
            pthread_cond_wait(&completion.cond, &completion.lock);
        }
    }
    pthread_mutex_unlock(&completion.lock);
    pthread_cond_destroy(&completion.cond);
    pthread_mutex_destroy(&completion.lock);

    if (queue_status != RETURN_OK || completion.status != 0) {
        return bus_error_general;
    }
    return bus_error_success;
}

/* Read-only: derived on demand from Wifi_Wei_Rfc_Config via
 * wei_compute_rfc_mask(); not backed by any OVSDB column. Kept on
 * wifi_rfc_dml_parameters_t as an in-memory cache for the existing
 * OneWifi apps (wifi_linkquality, wifi_monitor, wifi_stats_assoc_client)
 * that already branch on it. */
static bus_error_t wei_get_rfc_mask_param(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)name;
    (void)user_data;
    wifi_rfc_dml_parameters_t *wei_rfc = get_ctrl_rfc_parameters();
    p_data->data_type = bus_data_type_uint32;
    p_data->raw_data.u32 = (uint32_t)wei_rfc->wei_rfc_mask;
    p_data->raw_data_len = sizeof(uint32_t);
    return bus_error_success;
}

static bus_error_t wei_get_ignite_enable(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)name;
    (void)user_data;
    p_data->data_type = bus_data_type_boolean;
    p_data->raw_data.b = g_wei_ignite_enable;
    p_data->raw_data_len = sizeof(bool);
    return bus_error_success;
}

static bus_error_t wei_set_ignite_enable(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    wei_rfc_field_update_t upd;

    if (p_data->data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d %s expects bool\n", __func__, __LINE__,
            name ? name : "NULL");
        return bus_error_invalid_input;
    }

    g_wei_ignite_enable = p_data->raw_data.b;

    /* field_id == -1: nothing to persist, just recompute the derived mask on
     * the ctrl thread and notify WEI so it re-syncs on its own. */
    memset(&upd, 0, sizeof(upd));
    upd.field_id = -1;
    push_event_to_ctrl_queue(&upd, sizeof(upd), wifi_event_type_command,
        wifi_event_type_wei_rfc_config, NULL);

    wifi_util_info_print(WIFI_CTRL, "%s:%d SET %s=%d\n", __func__, __LINE__,
        name ? name : "NULL", (int)g_wei_ignite_enable);
    return bus_error_success;
}

static int register_wei_bus_elements(bus_data_element_t *elements)
{
    unsigned int count = WEI_PARAM_TABLE_COUNT;

    for (unsigned int i = 0; i < count; i++) {
        elements[i].full_name = (char *)g_wei_param_table[i].dmpath;
        elements[i].type = bus_element_type_method;
        elements[i].cb_table.get_handler = wei_get_param;
        elements[i].cb_table.set_handler = wei_set_param;
        elements[i].cb_table.event_sub_handler = NULL;
        elements[i].bus_speed = slow_speed;
        elements[i].num_of_table_row = ZERO_TABLE;

        switch (g_wei_param_table[i].type) {
        case FIELD_BOOL:
            elements[i].data_model_prop.data_format = bus_data_type_boolean;
            break;
        case FIELD_UINT:
            elements[i].data_model_prop.data_format = bus_data_type_uint32;
            break;
        case FIELD_STRING:
            elements[i].data_model_prop.data_format = bus_data_type_string;
            break;
        }
    }

    elements[count].full_name = (char *)WEI_RFC_MASK;
    elements[count].type = bus_element_type_method;
    elements[count].cb_table.get_handler = wei_get_rfc_mask_param;
    elements[count].cb_table.set_handler = NULL;
    elements[count].cb_table.event_sub_handler = NULL;
    elements[count].bus_speed = slow_speed;
    elements[count].num_of_table_row = ZERO_TABLE;
    elements[count].data_model_prop.data_format = bus_data_type_uint32;
    count++;

    elements[count].full_name = (char *)WEI_IGNITE_ENABLE_DMPATH;
    elements[count].type = bus_element_type_method;
    elements[count].cb_table.get_handler = wei_get_ignite_enable;
    elements[count].cb_table.set_handler = wei_set_ignite_enable;
    elements[count].cb_table.event_sub_handler = NULL;
    elements[count].bus_speed = slow_speed;
    elements[count].num_of_table_row = ZERO_TABLE;
    elements[count].data_model_prop.data_format = bus_data_type_boolean;
    count++;

    /* Change-notification event; must be registered as a real bus element or
     * publish_fn()/WEI's subscribe_fn() on it silently fail (unknown element). */
    elements[count].full_name = (char *)WEI_RFC_CONFIG_CHANGED;
    elements[count].type = bus_element_type_event;
    elements[count].cb_table.get_handler = NULL;
    elements[count].cb_table.set_handler = NULL;
    elements[count].cb_table.event_sub_handler = NULL;
    elements[count].bus_speed = slow_speed;
    elements[count].num_of_table_row = ZERO_TABLE;
    elements[count].data_model_prop.data_format = bus_data_type_uint32;
    count++;

    return (int)count;
}

/* Recomputes the WEI_RFC_MAIN/LQ/GC/SC bitmask; mirrors WEI's own
 * WeiRFCParams::Wei_UpdateRfcMask() so both sides agree on semantics. */
static uint32_t wei_compute_rfc_mask(wei_rfc_dml_parameters_t *cfg)
{
    uint32_t mask = WEI_RFC_NONE;

    if (!cfg->wei_enable) {
        return mask;
    }
    mask |= WEI_RFC_MAIN;
    if (cfg->lq.home_enable || cfg->lq.client_enable) {
        mask |= WEI_RFC_LQ;
    }
    if (cfg->gc.home_enable || cfg->gc.client_enable) {
        mask |= WEI_RFC_GC;
    }
    if (cfg->sc.home_enable || cfg->sc.client_enable) {
        mask |= WEI_RFC_SC;
    }
    if (g_wei_ignite_enable) {
        mask |= WEI_RFC_IGNITE;
    }
    return mask;
}

static void wei_apply_field_update(wei_rfc_dml_parameters_t *cfg, wei_rfc_field_update_t *upd)
{
    if (upd->field_id < 0 || upd->field_id >= (int)WEI_PARAM_TABLE_COUNT) {
        return;
    }

    wei_param_entry_t *e = &g_wei_param_table[upd->field_id];
    char *field = (char *)cfg + e->offset;

    switch (e->type) {
    case FIELD_BOOL:
        *(bool *)field = upd->bval;
        break;
    case FIELD_UINT:
        *(uint32_t *)field = upd->uval;
        break;
    case FIELD_STRING:
        snprintf(field, e->field_size, "%s", upd->sval);
        break;
    }
}

/* WEI_RFC_MASK has no subscribers anywhere (WEI derives its own mask
 * locally; the only in-process reader, check_and_start_wei(), uses a
 * plain GET). Only WEI_RFC_CONFIG_CHANGED has a real subscriber (WEI's
 * WeiRFCParams::subscribeForChanges()), so that's all this publishes. */
static void wei_notify_rfc_config_changed(void)
{
    static uint32_t s_wei_rfc_generation = 0;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    raw_data_t data;

    s_wei_rfc_generation++;
    memset(&data, 0, sizeof(data));
    data.data_type = bus_data_type_uint32;
    data.raw_data.u32 = s_wei_rfc_generation;
    if (get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, WEI_RFC_CONFIG_CHANGED, &data) != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d publish %s failed\n", __func__, __LINE__, WEI_RFC_CONFIG_CHANGED);
    }
}

/* Single funnel for every WEI RFC config change, regardless of trigger
 * (rbus Set below, or an external direct OVSDB write via the monitor
 * callback in wifi_db_apis.c). Always runs on the ctrl thread. */
void process_wei_rfc_config_update(wei_rfc_field_update_t *upd)
{
    wei_rfc_dml_parameters_t *cfg = get_ctrl_wei_rfc_parameters();
    int status = 0;

    if (upd != NULL && upd->field_id >= 0) {
        wei_apply_field_update(cfg, upd);
        if (wifidb_update_wei_rfc_config(cfg) != 0) {
            status = -1;
            wifi_util_error_print(WIFI_CTRL, "%s:%d failed to persist Wifi_Wei_Rfc_Config\n",
                __func__, __LINE__);
        }
    }

    uint32_t mask = wei_compute_rfc_mask(cfg);
    wifi_rfc_dml_parameters_t *wei_rfc = get_ctrl_rfc_parameters();
    if (wei_rfc->wei_rfc_mask != (int)mask) {
        wei_rfc->wei_rfc_mask = (int)mask;
        /* In-memory only: Wifi_Wei_Rfc_Config (already persisted above) is the
         * sole source of truth, so this derived value is never written back
         * to OVSDB -- keep the DB-mirror struct in sync purely so the next
         * get_ctrl_rfc_parameters() refresh doesn't clobber it back to stale. */
        get_wifi_db_rfc_parameters()->wei_rfc_mask = (int)mask;
    }

    if (upd != NULL && upd->completion != NULL) {
        pthread_mutex_lock(&upd->completion->lock);
        upd->completion->status = status;
        upd->completion->done = true;
        pthread_cond_signal(&upd->completion->cond);
        pthread_mutex_unlock(&upd->completion->lock);
    }

    wei_notify_rfc_config_changed();
}

static void process_device_tunnel_status(const char *status)
{
    bool tunnel_status = false;
    wifi_event_subtype_t ces_t;

    if (strcmp(status, "Up") == 0) {
        tunnel_status = true;
    } else if (strcmp(status, "Down") == 0) {
        tunnel_status = false;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Received Unsupported value:%s\n", __func__,
            __LINE__, status);
        return;
    }

    ces_t = tunnel_status ? wifi_event_type_xfinity_tunnel_up : wifi_event_type_xfinity_tunnel_down;
    push_event_to_ctrl_queue(&tunnel_status, sizeof(tunnel_status), wifi_event_type_command, ces_t,
        NULL);
}

static void eventReceiveHandler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    char *pTmp = NULL;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d TunnelStatus callback event=%s data=%p\n", __func__,
        __LINE__, event_name != NULL ? event_name : "NULL", (void *)p_data);

    if (event_name != NULL && p_data != NULL &&
        (strcmp(event_name, WIFI_DEVICE_TUNNEL_STATUS) == 0) &&
        p_data->value.data_type == bus_data_type_string) {
        pTmp = (char *)p_data->value.raw_data.bytes;
        if (pTmp == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: Unable to get value in event:%s\n", __func__,
                __LINE__, event_name);
            return;
        }
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Unsupported event:%s:%x\n", __func__, __LINE__,
            event_name != NULL ? event_name : "NULL",
            p_data != NULL ? p_data->value.data_type : 0);
        return;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d TunnelStatus callback value=%s\n", __func__, __LINE__,
        pTmp);
    process_device_tunnel_status(pTmp);
}

static void subscribe_device_tunnel_status(wifi_ctrl_t *ctrl)
{
    wifi_bus_desc_t *bus_desc = get_bus_descriptor();
    bus_error_t rc;

    if (ctrl == NULL || bus_desc == NULL || ctrl->hotspot_enabled == false ||
        ctrl->device_tunnel_status_subscribed) {
        return;
    }

    rc = bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_DEVICE_TUNNEL_STATUS,
        eventReceiveHandler, NULL, 0);
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Tunnel status subscribe rc=%d\n", __func__, __LINE__,
        rc);
    if (rc == bus_error_success || rc == bus_error_subscription_already_exist) {
        ctrl->device_tunnel_status_subscribed = true;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to subscribe to %s, rc:%d\n", __func__,
            __LINE__, WIFI_DEVICE_TUNNEL_STATUS, rc);
    }
}

static void hotspotStatusHandler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_bus_desc_t *bus_desc = get_bus_descriptor();
    bus_error_t rc;

    if (ctrl == NULL || bus_desc == NULL || event_name == NULL || p_data == NULL ||
        strcmp(event_name, WIFI_HOTSPOT_STATUS) != 0 ||
        p_data->value.data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid hotspot enable event\n", __func__,
            __LINE__);
        return;
    }

    ctrl->hotspot_enabled = p_data->value.raw_data.b;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Hotspot enable event value=%d tunnel_subscribed=%d\n",
        __func__, __LINE__, ctrl->hotspot_enabled,
        ctrl->device_tunnel_status_subscribed);

    if (ctrl->hotspot_enabled) {
        subscribe_device_tunnel_status(ctrl);
    } else {
        if (ctrl->device_tunnel_status_subscribed) {
            rc = bus_desc->bus_event_unsubs_fn(&ctrl->handle, WIFI_DEVICE_TUNNEL_STATUS);
            if (rc == bus_error_success) {
                ctrl->device_tunnel_status_subscribed = false;
            } else {
                wifi_util_error_print(WIFI_CTRL,
                    "%s:%d Failed to unsubscribe from %s, rc:%d\n",
                    __func__, __LINE__, WIFI_DEVICE_TUNNEL_STATUS, rc);
            }
        }
    }
}

static void frame_802_11_injector_Handler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    frame_data_t *data_ptr;
    unsigned int len = 0;
    frame_data_t frame_data;
    memset(&frame_data, 0, sizeof(frame_data));

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Recvd Event\n", __func__, __LINE__);

    if ((p_data == NULL) || (p_data->value.data_type != bus_data_type_bytes)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: event:%s NULL payload or Unsupported data type\n", __func__,
            __LINE__, event_name);
        return;
    }

    len = p_data->value.raw_data_len;
    data_ptr = (frame_data_t *)p_data->value.raw_data.bytes;

    if (data_ptr != NULL && len != 0) {
        size_t frame_hdr_len = sizeof(frame_data_t) - MAX_FRAME_SZ;
        size_t payload_len;

        if (len < frame_hdr_len) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d invalid frame blob len:%u\n", 
                __func__, __LINE__, len);
            return;
        }

        if (data_ptr->frame.len > MAX_FRAME_SZ) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d frame.len too large:%u\n", 
                __func__, __LINE__, data_ptr->frame.len);
            return;
        }

        payload_len = len - frame_hdr_len;
        if ((size_t)data_ptr->frame.len > payload_len) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d frame.len:%u exceeds payload:%zu\n", 
                __func__, __LINE__, data_ptr->frame.len, payload_len);
            return;
        }

        memcpy((uint8_t *)&frame_data.frame.sta_mac, (uint8_t *)&data_ptr->frame.sta_mac,
            sizeof(mac_address_t));
        frame_data.frame.ap_index = data_ptr->frame.ap_index;
        frame_data.frame.len = data_ptr->frame.len;
        frame_data.frame.type = data_ptr->frame.type;
        frame_data.frame.dir = data_ptr->frame.dir;
        frame_data.frame.sig_dbm = data_ptr->frame.sig_dbm;
        frame_data.frame.phy_rate = data_ptr->frame.phy_rate;
        frame_data.frame.recv_freq = data_ptr->frame.recv_freq;
        frame_data.frame.data = data_ptr->frame.data;

        memcpy(&frame_data.data, data_ptr->data, data_ptr->frame.len);
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: vap_index:%d len:%d frame_byte:%d\r\n", __func__,
            __LINE__, frame_data.frame.ap_index, len, frame_data.frame.len);
        wifi_util_dbg_print(WIFI_CTRL,
            "%s:%d: frame_data.type:%d frame_data.dir:%d frame_data.sig_dbm:%d phy_rate:%d\r\n",
            __func__, __LINE__, frame_data.frame.type, frame_data.frame.dir,
            frame_data.frame.sig_dbm, frame_data.frame.phy_rate);
#ifdef WIFI_HAL_VERSION_3_PHASE2
        mgmt_wifi_frame_recv(frame_data.frame.ap_index, &frame_data.frame);
#else
#if defined(_XB7_PRODUCT_REQ_) || defined (_SCXF11BFL_PRODUCT_REQ_)
        mgmt_wifi_frame_recv(frame_data.frame.ap_index, frame_data.frame.sta_mac, frame_data.data,
            frame_data.frame.len, frame_data.frame.type, frame_data.frame.dir,
            frame_data.frame.sig_dbm, frame_data.frame.phy_rate, frame_data.frame.recv_freq);
#else
        mgmt_wifi_frame_recv(frame_data.frame.ap_index, frame_data.frame.sta_mac, frame_data.data,
            frame_data.frame.len, frame_data.frame.type, frame_data.frame.dir, frame_data.frame.recv_freq);
#endif
#endif
    }
}

static void wps_test_event_receive_handler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    uint32_t vap_index = 0;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus event name=%s\n", __func__, __LINE__, event_name);

    if (p_data->value.data_type != bus_data_type_uint32) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d event:%s wrong data type:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
        return;
    }

    vap_index = p_data->value.raw_data.u32;

    if (wifi_util_is_vap_index_valid(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop,
            (int)vap_index)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d wifi wps test vap_index:%d\n", __func__, __LINE__,
            vap_index);
        push_event_to_ctrl_queue(&vap_index, sizeof(vap_index), wifi_event_type_command,
            wifi_event_type_command_wps, NULL);
    } else {
        uint32_t max_vaps = MAX_NUM_VAP_PER_RADIO * getNumberRadios();
        wifi_util_error_print(WIFI_CTRL, "%s:%d wifi wps test invalid vap_index:%d max_vap:%d\n",
            __func__, __LINE__, vap_index, max_vaps);
    }
}

#if defined(EASY_MESH_NODE)
static void wifi_sta_2g_status_handler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Received event:%s with data type :%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
    return;
}

static void wifi_sta_5g_status_handler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Received event:%s with data type:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
    return;
}
#endif

/**
* Hotspot app uses this to kick stations which won't complete DHCP in time.
* Expected command from hotspot app:
* Device.X_COMCAST-COM_GRE.Hotspot.RejectAssociatedClient <mac>_<vap_index>
*/

static void hotspot_client_dhcp_failure_disconnect(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    char *pTmp = NULL;
    char mac[18] = {0};
    int index = 0;
    char tmp_str[128] = {0};

    if (p_data->value.data_type != bus_data_type_string)
    {
        wifi_util_error_print(WIFI_CTRL, "%s:%d event:%s wrong data type:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
        return;
    }
       
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Received event:%s with data type:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
    
    pTmp = (char *)p_data->value.raw_data.bytes;

    if((strcmp(event_name, HOTSPOT_CLIENT_DHCP_FAILURE_DISCONNECTED) != 0) || (pTmp == NULL)) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Invalid event received,%s:%x\n", __func__, __LINE__, event_name, p_data->value.data_type);
        return;
    }
    // Find the position of the underscore
    char *tmp = strchr(pTmp, '_');
    if (tmp != NULL) {
        // Copy MAC (characters before '_')
        size_t mac_len = (size_t)(tmp - pTmp);
        strncpy(mac, pTmp, mac_len);
        mac[mac_len] = '\0';

        // Convert index (characters after '_') to integer
        index = atoi(tmp + 1);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid  format:\n", __func__, __LINE__);
        return;

    }
    snprintf(tmp_str, sizeof(tmp_str), "%d-%s-20", (index-1),mac);
    push_event_to_ctrl_queue(tmp_str, (strlen(tmp_str) + 1), wifi_event_type_command, wifi_event_type_command_kick_assoc_devices, NULL);
}

#if defined(RDKB_EXTENDER_ENABLED)
static void eth_bh_status_handler(char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    bool eth_bh_status;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d recvd event:%s\n", __func__, __LINE__, event_name);

    if ((strcmp(event_name, ETH_BH_STATUS) == 0) && (p_data->value.data_type == bus_data_type_boolean)) {
        eth_bh_status = p_data->value.raw_data.b;

        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: event: %s value: %d\n", __func__, __LINE__,
            event_name, eth_bh_status);
        push_event_to_ctrl_queue(&eth_bh_status, sizeof(eth_bh_status), wifi_event_type_command,
            wifi_event_type_eth_bh_status, NULL);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: unsupported event: %s:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
    }
}

static int eth_bh_status_notify()
{
    bool eth_bh_status;
    wifi_ctrl_t *ctrl;
    int rc = bus_error_success;
    raw_data_t data;
    memset(&data, 0, sizeof(raw_data_t));

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    rc = get_bus_descriptor()->bus_data_get_fn(&ctrl->handle, ETH_BH_STATUS, &data);
    if (data.data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d '%s' bus_data_get_fn failed with data_type:0x%x, rc:%d\n", __func__, __LINE__,
            LAST_REBOOT_REASON_NAMESPACE, data.data_type, rc);
        return rc;
    }

    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d bus_geti_fn failed for [%s] with error [%d]\n",
            __func__, __LINE__, ETH_BH_STATUS, rc);
        return RETURN_ERR;
    }

    eth_bh_status = data.raw_data.b;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: event: %s value: %d\n", __func__, __LINE__,
        ETH_BH_STATUS, eth_bh_status);
    push_event_to_ctrl_queue(&eth_bh_status, sizeof(eth_bh_status), wifi_event_type_command,
        wifi_event_type_eth_bh_status, NULL);

    return RETURN_OK;
}
#endif

static void acs_keep_out_evt_handler(char* event_name, bus_data_prop_t *p_data, void *userData)
{    
    (void)userData;
    if (p_data->value.data_type != bus_data_type_string) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d event:%s wrong data type:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
        return;
    }
    char *json_schema = (char *)p_data->value.raw_data.bytes;
    if (json_schema == NULL) {
        return;
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d Received bus ACS Keep-Out json_schema: %s \n", __func__, __LINE__, json_schema);
    push_event_to_ctrl_queue(json_schema, (strlen(json_schema) + 1),wifi_event_type_webconfig,wifi_event_webconfig_data_to_hal_apply,NULL);
}

void *bus_get_keep_out_json()
{
    bus_error_t rc;
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    raw_data_t data;
    memset(&data, 0, sizeof(raw_data_t));
    rc = get_bus_descriptor()->bus_data_get_fn(&g_wifi_mgr->ctrl.handle, ACS_KEEP_OUT, &data);
    if (data.data_type != bus_data_type_string) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d '%s' bus_data_get_fn failed with data_type:0x%x, rc:%d\n", __func__, __LINE__,
            ACS_KEEP_OUT, data.data_type, rc);
        get_bus_descriptor()->bus_data_free_fn(&data);
        return NULL;
    }
    char *json_schema = (char *)malloc((data.raw_data_len + 1) * sizeof(char));
    strncpy(json_schema, (char *)data.raw_data.bytes, data.raw_data_len);
    json_schema[data.raw_data_len] = '\0';
    wifi_util_info_print(WIFI_CTRL, "%s:%d bus get json_schema: %s \n", __func__, __LINE__,
        json_schema);
    get_bus_descriptor()->bus_data_free_fn(&data);
    return (void *)json_schema;
}

void speed_test_handler (char *event_name, bus_data_prop_t *p_data, void *userData)
{
    (void)userData;
    speed_test_data_t speed_test_data = { 0 };

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if ((p_data->value.data_type != bus_data_type_uint32)) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d event:%s wrong data_type:%x\n", __func__, __LINE__,
            event_name, p_data->value.data_type);
        return;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s: %d event name : [%s] Data received : [%u]\n", __func__,
        __LINE__, event_name, p_data->value.raw_data.u32);

    if ((strcmp(event_name, SPEEDTEST_STATUS)) == 0) {
        ctrl->speed_test_running = p_data->value.raw_data.u32;
    } else if ((strcmp(event_name, SPEEDTEST_SUBSCRIBE)) == 0) {
        ctrl->speed_test_timeout = p_data->value.raw_data.u32;
    }
    speed_test_data.speed_test_running = ctrl->speed_test_running;
    speed_test_data.speed_test_timeout = ctrl->speed_test_timeout;
    push_event_to_ctrl_queue(&speed_test_data, sizeof(speed_test_data_t),
        wifi_event_type_speed_test, 0, NULL);
    return;
}

void update_speedtest_tout_value()
{
    char const *name = SPEEDTEST_SUBSCRIBE;
    int rc = bus_error_success;
    raw_data_t data;
    memset(&data, 0, sizeof(raw_data_t));

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d NULL Pointer \n", __func__, __LINE__);
        return;
    }

    rc = get_bus_descriptor()->bus_data_get_fn(&ctrl->handle, name, &data);
    if (data.data_type != bus_data_type_uint32) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d '%s' bus_data_get_fn failed with data_type:0x%x, rc:%d\n", __func__, __LINE__,
            LAST_REBOOT_REASON_NAMESPACE, data.data_type, rc);
        return;
    }

    if (rc != bus_error_success) {
        wifi_util_dbg_print(WIFI_CTRL, "%s: %d bus_data_get_fn failed for %s with error %d\n",
            __func__, __LINE__, name, rc);
        return;
    }

    ctrl->speed_test_timeout = (int)data.raw_data.u32;
    wifi_util_dbg_print(WIFI_CTRL, "%s: %d Init time speedtest timeout  : %d\n", __func__, __LINE__,
        ctrl->speed_test_timeout);
}

void event_receive_subscription_handler(char *event_name, bus_error_t error, void *userData)
{
    (void)userData;
    wifi_util_dbg_print(WIFI_CTRL, "%s: %d event name (%s) subscribe %s\n", __func__, __LINE__,
        event_name, error == bus_error_success ? "success" : "failed");
    if ((error == bus_error_success) && ((strcmp(event_name, SPEEDTEST_SUBSCRIBE)) == 0)) {
        update_speedtest_tout_value();
    }
}

void bus_subscribe_events(wifi_ctrl_t *ctrl)
{
    wifi_bus_desc_t *bus_desc = get_bus_descriptor();

    bus_event_sub_t bus_marker_events[] = {
        { WIFI_NORMALIZED_RSSI_LIST, NULL, 0, 0, MarkerListConfigHandler, NULL, NULL, NULL, false },
        { WIFI_SNR_LIST,             NULL, 0, 0, MarkerListConfigHandler, NULL, NULL, NULL, false },
        { WIFI_CLI_STAT_LIST,        NULL, 0, 0, MarkerListConfigHandler, NULL, NULL, NULL, false },
        { WIFI_TxRx_RATE_LIST,       NULL, 0, 0, MarkerListConfigHandler, NULL, NULL, NULL, false },
        { SPEEDTEST_STATUS,          NULL, 0, 0, speed_test_handler,      NULL, NULL, NULL, false },
        { SPEEDTEST_SUBSCRIBE,       NULL, 0, 0, speed_test_handler,      NULL, NULL, NULL, false },
    };

    int consumer_app_file = -1;
    char file_name[512] = "/tmp/wifi_webconfig_consumer_app";
    consumer_app_file = access(file_name, F_OK);

    if (consumer_app_file == 0 && ctrl->bus_events_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_WAN_FAILOVER_TEST, wan_failover_handler,
                NULL, 0) != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe
            // failed\n",__FUNCTION__, __LINE__, WIFI_WAN_FAILOVER_TEST);
        } else {
            ctrl->bus_events_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, WIFI_WAN_FAILOVER_TEST);
        }
    }

    if (ctrl->marker_list_config_subscribed == false) {
        if (bus_desc->bus_event_subs_ex_async_fn(&ctrl->handle, bus_marker_events,
                ARRAY_SIZE(bus_marker_events), event_receive_subscription_handler,
                0) != bus_error_success) {
        } else {
            ctrl->marker_list_config_subscribed = true;
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: bus event subscribe success\n", __FUNCTION__,
                __LINE__);
        }
    }

#if defined(GATEWAY_FAILOVER_SUPPORTED)
    if (ctrl->active_gateway_check_subscribed == false) {
        // Check whether GFO is applicable or not. If not supported then no need to subscribe.
        raw_data_t data;
        bool bGFOSuppportFlag = TRUE;

        memset(&data, 0, sizeof(raw_data_t));
        int rc = get_bus_descriptor()->bus_data_get_fn(&ctrl->handle,
            TR181_GLOBAL_FEATURE_PARAM_GFO_SUPPORTED, &data);
        if (rc == bus_error_success) {
            bGFOSuppportFlag = data.raw_data.b;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: param:%s feature:%s\n", __FUNCTION__,
                __LINE__, TR181_GLOBAL_FEATURE_PARAM_GFO_SUPPORTED,
                bGFOSuppportFlag ? "SUPPORTED" : "NOT SUPPORTED");
        }

        if (FALSE == bGFOSuppportFlag) {
            ctrl->active_gateway_check_subscribed = true;
            wifi_util_info_print(WIFI_CTRL,
                "%s:%d bus: bus event:%s ignoring subscribe due to GatewayFailOver feature not "
                "supported\n",
                __FUNCTION__, __LINE__, WIFI_ACTIVE_GATEWAY_CHECK);
        } else {
            if (bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_ACTIVE_GATEWAY_CHECK,
                    activeGatewayCheckHandler, NULL, 0) != bus_error_success) {
            } else {
                ctrl->active_gateway_check_subscribed = true;
                wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                    __FUNCTION__, __LINE__, WIFI_ACTIVE_GATEWAY_CHECK);
            }
        }
    }
#endif

    if (consumer_app_file == 0 && ctrl->tunnel_events_subscribed == false) {
        // TODO - what's the namespace for the event
        int rc = bus_desc->bus_event_subs_fn(&ctrl->handle, "TunnelStatus", hotspotTunnelHandler,
            NULL, 0);
        if (rc != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL,"%s:%d TunnelStatus subscribe Failed, rc:
            // %d\n",__FUNCTION__, __LINE__, rc);
        } else {
            ctrl->tunnel_events_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d TunnelStatus subscribe success, rc: %d\n",
                __FUNCTION__, __LINE__, rc);
        }
    }

    if (ctrl->mesh_status_subscribed == false) {
        int rc = bus_desc->bus_event_subs_fn(&ctrl->handle, MESH_STATUS, meshStatusHandler, NULL,
            0);
        if (rc != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL,"%s:%d MeshStatus subscribe Failed, rc:
            // %d\n",__FUNCTION__, __LINE__, rc);
        } else {
            ctrl->mesh_status_subscribed = true;
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d MeshStatus subscribe success, rc: %d\n",
                __FUNCTION__, __LINE__, rc);
        }
    }

#if defined(RDKB_EXTENDER_ENABLED) || defined(WAN_FAILOVER_SUPPORTED)
    if (ctrl->device_mode_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_DEVICE_MODE, deviceModeHandler, NULL,
                0) != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL,"%s:%d bus: bus event:%s subscribe
            // failed\n",__FUNCTION__, __LINE__, WIFI_DEVICE_MODE);
        } else {
            ctrl->device_mode_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, WIFI_DEVICE_MODE);
        }
    }
#endif

    /* PODs do not provide the gateway GRE hotspot parameter. */
    if (ctrl->dev_type != dev_subtype_pod && ctrl->hotspot_status_subscribed == false) {
        bus_error_t rc = bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_HOTSPOT_STATUS,
            hotspotStatusHandler, NULL, 0);
        if (rc == bus_error_success || rc == bus_error_subscription_already_exist) {
            ctrl->hotspot_status_subscribed = true;
            raw_data_t hs_data;
            memset(&hs_data, 0, sizeof(raw_data_t));
            rc = bus_desc->bus_data_get_fn(&ctrl->handle, WIFI_HOTSPOT_STATUS, &hs_data);
            if (rc == bus_error_success && hs_data.data_type == bus_data_type_boolean) {
                ctrl->hotspot_enabled = hs_data.raw_data.b;
                if (ctrl->hotspot_enabled) {
                    wifi_util_info_print(WIFI_CTRL, "%s:%d Hotspot already Enabled at startup\n",
                        __func__, __LINE__);
                }
                subscribe_device_tunnel_status(ctrl);
            }
            bus_desc->bus_data_free_fn(&hs_data);
        } else {
            wifi_util_error_print(WIFI_CTRL, "%s:%d %s subscription failed, rc:%d\n", __func__,
                __LINE__, WIFI_HOTSPOT_STATUS, rc);
        }
    }

    subscribe_device_tunnel_status(ctrl);

    if (consumer_app_file == 0 && ctrl->device_wps_test_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, BUS_WIFI_WPS_PIN_START,
                wps_test_event_receive_handler, NULL, 0) != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL,"%s:%d bus: bus event:%s subscribe
            // failed\n",__FUNCTION__, __LINE__, BUS_WIFI_WPS_PIN_START);
        } else {
            ctrl->device_wps_test_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, BUS_WIFI_WPS_PIN_START);
        }
    }

    if (consumer_app_file == 0 && ctrl->test_device_mode_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, TEST_WIFI_DEVICE_MODE, testDeviceModeHandler,
                NULL, 0) != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL,"%s:%d bus: bus event:%s subscribe
            // failed\n",__FUNCTION__, __LINE__, TEST_WIFI_DEVICE_MODE);
        } else {
            ctrl->test_device_mode_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, TEST_WIFI_DEVICE_MODE);
        }
    }

    if (consumer_app_file == 0 && ctrl->frame_802_11_injector_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_FRAME_INJECTOR_TO_ONEWIFI,
                frame_802_11_injector_Handler, NULL, 0) != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL,"%s:%d bus: bus event:%s subscribe
            // failed\n",__FUNCTION__, __LINE__, WIFI_FRAME_INJECTOR_TO_ONEWIFI);
        } else {
            ctrl->frame_802_11_injector_subscribed = true;
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, WIFI_FRAME_INJECTOR_TO_ONEWIFI);
        }
    }

    if (ctrl->mesh_keep_out_chans_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, ACS_KEEP_OUT, acs_keep_out_evt_handler, NULL,
                0) != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL,"%s:%d bus: bus event:%s subscribe
            // failed\n",__FUNCTION__, __LINE__, ACS_KEEP_OUT);
        } else {
            ctrl->mesh_keep_out_chans_subscribed = true;
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, ACS_KEEP_OUT);
        }
    }

#if defined(RDKB_EXTENDER_ENABLED)
    if (ctrl->eth_bh_status_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, ETH_BH_STATUS, eth_bh_status_handler, NULL,
                0) != bus_error_success) {
            // wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe failed\n",
            // __FUNCTION__,
            //     __LINE__, ETH_BH_STATUS);
        } else {
            ctrl->eth_bh_status_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, ETH_BH_STATUS);
            eth_bh_status_notify();
        }
    }
#endif

#if defined(EASY_MESH_NODE)
    if (ctrl->wifi_sta_2g_status_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_STA_2G_VAP_CONNECT_STATUS, wifi_sta_2g_status_handler, NULL,
                0) != bus_error_success) {
              wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe failed\n",
              __FUNCTION__,
                  __LINE__, WIFI_STA_2G_VAP_CONNECT_STATUS);
        } else {
            ctrl->wifi_sta_2g_status_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, WIFI_STA_2G_VAP_CONNECT_STATUS);
        }
    }

    if (ctrl->wifi_sta_5g_status_subscribed == false) {
        if (bus_desc->bus_event_subs_fn(&ctrl->handle, WIFI_STA_5G_VAP_CONNECT_STATUS, wifi_sta_5g_status_handler, NULL,
                0) != bus_error_success) {
              wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe failed\n",
              __FUNCTION__,
                  __LINE__, WIFI_STA_5G_VAP_CONNECT_STATUS);
        } else {
            ctrl->wifi_sta_5g_status_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, WIFI_STA_5G_VAP_CONNECT_STATUS);
        }
    }
#endif

    if (!ctrl->hotspot_client_dhcp_failure_subscribed && ctrl->hotspot_enabled) {
        bus_error_t rc = bus_error_success;
        rc = bus_desc->bus_event_subs_fn(&ctrl->handle, HOTSPOT_CLIENT_DHCP_FAILURE_DISCONNECTED,
            hotspot_client_dhcp_failure_disconnect, NULL, 0);
        if (rc == bus_error_success) {
            ctrl->hotspot_client_dhcp_failure_subscribed = true;
            wifi_util_info_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe success\n",
                __FUNCTION__, __LINE__, HOTSPOT_CLIENT_DHCP_FAILURE_DISCONNECTED);
        } else if (rc != bus_error_timeout) {
            // To avoid log flooding due to registration failure
            wifi_util_error_print(WIFI_CTRL, "%s:%d bus: bus event:%s subscribe fail\n",
                __FUNCTION__, __LINE__, HOTSPOT_CLIENT_DHCP_FAILURE_DISCONNECTED);
        } else {
            wifi_util_dbg_print(WIFI_CTRL,
                "%s:%d bus: bus event:%s subscribe fail due to timeout\n", __FUNCTION__, __LINE__,
                HOTSPOT_CLIENT_DHCP_FAILURE_DISCONNECTED);
        }
    }
}

bus_error_t get_sta_connection_timeout(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    vap_svc_t *ext_svc;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if (name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s bus: bus property=%s\n", __FUNCTION__, name);

    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    if (ext_svc != NULL) {
        if (strcmp(name, WIFI_STA_SELFHEAL_CONNECTION_TIMEOUT) == 0) {

            p_data->data_type = bus_data_type_boolean;
            p_data->raw_data.b = ext_svc->u.ext.selfheal_status;
            p_data->raw_data_len = sizeof(ext_svc->u.ext.selfheal_status);

        }
    }

    return bus_error_success;
}

// Convert float to uint8_t and return as raw data
static bus_error_t set_float_as_uint8(raw_data_t *p_data, float value, const char *func, int line)
{
    uint8_t uint8_value;
    
    // Validate float is in range 0-100
    if (value < 0.0f || value > 100.0f) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Float value out of range [%f]\n", func, line, value);
        return bus_error_invalid_operation;
    }
    
    // Convert float to uint8_t 
    uint8_value = (uint8_t)(value);
    
    // Set data type and value
    p_data->data_type = bus_data_type_uint8;
    p_data->raw_data.u8 = uint8_value;
    
    wifi_util_dbg_print(WIFI_CTRL, "[%s:%d] Float Value: %f, uint8_t: %u\n",
        func, line, value, uint8_value);
    
    return bus_error_success;
}

// Updated get_ignite_attributes function
bus_error_t get_ignite_attributes(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    unsigned int index = 0;
    char extension[64] = { 0 };
    
    if (name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
             __LINE__);
        return bus_error_invalid_input;
    }
    
    sscanf(name, "Device.WiFi.Ignite_Control.%d.%s", &index, extension);
    if (index == 0 || index > getNumberRadios()) {
        wifi_util_error_print(WIFI_CTRL, "%s Invalid index %d\n", __FUNCTION__, index);
        return bus_error_invalid_operation;
    }
    
    if (strcmp(extension, "MinChutilThreshold") == 0) {
        return set_float_as_uint8(p_data, mgr->ignite_config[index-1].min_chanutil_threshold,
            __func__, __LINE__);
    } else if (strcmp(extension, "MaxChutilThreshold") == 0) {
        return set_float_as_uint8(p_data, mgr->ignite_config[index-1].max_chanutil_threshold,
                            __func__, __LINE__);
    } else if (strcmp(extension, "SNRThreshold") == 0) {
        return set_float_as_uint8(p_data, mgr->ignite_config[index-1].SNR_threshold,
                            __func__, __LINE__);
    } else if (strcmp(extension, "SNRDifference") == 0) {
        return set_float_as_uint8(p_data, mgr->ignite_config[index-1].SNR_difference,
                            __func__, __LINE__);
    } else {
        wifi_util_error_print(WIFI_CTRL, "[%s:%d] Unsupported command [%s]\n",
             __func__, __LINE__, extension);
        return bus_error_invalid_operation;
    }
    
    return bus_error_success;
}

// Validation function for uint8_t values (0-100 only)
int validate_ignite_config(char *extension, uint8_t value) {
    if (value > 100) {
        wifi_util_error_print(WIFI_CTRL, "[%s %d] %s configured out of range [%u]\n",
                             __func__, __LINE__, extension, value);
        return RETURN_ERR;
    }
    
    return RETURN_OK;
}

bus_error_t set_ignite_attributes(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    uint8_t value = 0;
    unsigned int index = 0;
    int ret = RETURN_OK;
    char extension[64] = { 0 };
    unsigned int num_of_radios = getNumberRadios();
    
    sscanf(name, "Device.WiFi.Ignite_Control.%d.%s", &index, extension);
    if (index == 0 || index > num_of_radios) {
        wifi_util_error_print(WIFI_CTRL, "%s Invalid index %u\n", __FUNCTION__, index);
        return bus_error_invalid_operation;
    }
    
    pthread_mutex_lock(&g_apply_ignite_config.lock);
    
    // Set ignite_name based on index
    switch (index) {
        case 1:
            strncpy(g_apply_ignite_config.config[index-1].ignite_name, "ignite_2g", 
                    sizeof(g_apply_ignite_config.config[index-1].ignite_name) - 1);
            break;
        case 2:
            strncpy(g_apply_ignite_config.config[index-1].ignite_name, "ignite_5g", 
                    sizeof(g_apply_ignite_config.config[index-1].ignite_name) - 1);
            break;
        case 3:
            strncpy(g_apply_ignite_config.config[index-1].ignite_name, "ignite_6g", 
                    sizeof(g_apply_ignite_config.config[index-1].ignite_name) - 1);
            break;
        default:
            pthread_mutex_unlock(&g_apply_ignite_config.lock);
            wifi_util_error_print(WIFI_CTRL, "[%s %d] Unsupported index [%u]\n", 
                                 __func__, __LINE__, index);
            return bus_error_invalid_operation;
    }
    
    value = p_data->raw_data.u8;
    // Validate the uint8_t value (0-100 only)
    ret = validate_ignite_config(extension, value);
    if (ret == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s %d Invalid config for %s\n", __func__, __LINE__, extension);
        pthread_mutex_unlock(&g_apply_ignite_config.lock);
        return bus_error_invalid_operation;
    }
  // Store in appropriate field (convert uint8_t to float)
    if (strcmp(extension, "MinChutilThreshold") == 0) {
        g_apply_ignite_config.config[index-1].min_chanutil_threshold = (float)value;
        wifi_util_dbg_print(WIFI_CTRL, "[%s %d] MinChutilThreshold : %u -> %f\n",
                             __func__, __LINE__, value, 
                             g_apply_ignite_config.config[index-1].min_chanutil_threshold);
    } else if (strcmp(extension, "MaxChutilThreshold") == 0) {
        g_apply_ignite_config.config[index-1].max_chanutil_threshold = (float)value;
        wifi_util_dbg_print(WIFI_CTRL, "[%s %d] MaxChutilThreshold: %u -> %f\n",
                             __func__, __LINE__, value,
                             g_apply_ignite_config.config[index-1].max_chanutil_threshold);
    } else if (strcmp(extension, "SNRThreshold") == 0) {
        g_apply_ignite_config.config[index-1].SNR_threshold = (float)value;
        wifi_util_dbg_print(WIFI_CTRL, "[%s %d] SNRThreshold : %u -> %f\n",
                             __func__, __LINE__, value,
                             g_apply_ignite_config.config[index-1].SNR_threshold);
    } else if (strcmp(extension, "SNRDifference") == 0) {
        g_apply_ignite_config.config[index-1].SNR_difference = (float)value;
        wifi_util_dbg_print(WIFI_CTRL, "[%s %d] SNRDifference : %u -> %f\n",
                             __func__, __LINE__, value,
                             g_apply_ignite_config.config[index-1].SNR_difference);
    } else {
        pthread_mutex_unlock(&g_apply_ignite_config.lock);
        wifi_util_error_print(WIFI_CTRL, "[%s %d] Unsupported Parameter\n", __func__, __LINE__);
        return bus_error_invalid_operation;
    }
    g_apply_ignite_config.is_pending = true;
    pthread_mutex_unlock(&g_apply_ignite_config.lock);
    return bus_error_success;
}


bus_error_t apply_ignite_config(char *paramName,
                                raw_data_t *value,
                                bus_user_data_t *user_data)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    webconfig_subdoc_data_t data;
    char *str;
    unsigned int num_of_radios = getNumberRadios();

    if (mgr == NULL || ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL pointers\n", __func__, __LINE__);
        return bus_error_general;
    }

    pthread_mutex_lock(&g_apply_ignite_config.lock);

    if (!g_apply_ignite_config.is_pending) {
        pthread_mutex_unlock(&g_apply_ignite_config.lock);
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d No pending changes\n", __func__, __LINE__);
        return bus_error_success;
    }

    // Prepare data for encoding
    memset(&data, 0, sizeof(webconfig_subdoc_data_t));
    data.u.decoded.num_radios = num_of_radios;

    // Copy pending config to data
    memcpy(&data.u.decoded.ignite_config, &g_apply_ignite_config.config,
           num_of_radios * sizeof(ignite_config_t));

    // Clear dirty flag
    g_apply_ignite_config.is_pending = false;

    pthread_mutex_unlock(&g_apply_ignite_config.lock);

    // Encode and push to queue
    if (webconfig_encode(&ctrl->webconfig, &data, webconfig_subdoc_type_ignite)
        == webconfig_error_none) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d webconfig_encode success\n", __FUNCTION__, __LINE__);
        str = (char *)data.u.encoded.raw;
        push_event_to_ctrl_queue(str, strlen(str), wifi_event_type_webconfig,
                                 wifi_event_webconfig_set_ignite_data, NULL);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d webconfig_encode failed\n", __func__, __LINE__);
        webconfig_data_free(&data);
        return bus_error_general;
    }

    webconfig_data_free(&data);
    return bus_error_success;
}

void init_pending_ignite_config(void)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    unsigned int num_radios = getNumberRadios();

    pthread_mutex_lock(&g_apply_ignite_config.lock);

    // Initialize with current mgr config
    memcpy(&g_apply_ignite_config.config, &mgr->ignite_config,
           num_radios * sizeof(ignite_config_t));

    for (unsigned int i = 0; i < num_radios; i++) {
         wifi_util_dbg_print(WIFI_CTRL, "[%s %d] Ignite config for radio %u : [%s %f %f %f %f]\n", __func__, __LINE__, i, g_apply_ignite_config.config[i].ignite_name, g_apply_ignite_config.config[i].min_chanutil_threshold, g_apply_ignite_config.config[i].max_chanutil_threshold, g_apply_ignite_config.config[i].SNR_threshold,  g_apply_ignite_config.config[i].SNR_difference);
    }
    g_apply_ignite_config.is_pending = false;

    pthread_mutex_unlock(&g_apply_ignite_config.lock);
}

void init_ignite_function(void) {
    memset(&g_apply_ignite_config, 0, sizeof(g_apply_ignite_config));
    g_apply_ignite_config.is_pending = false;
    pthread_mutex_init(&g_apply_ignite_config.lock, NULL);
    init_pending_ignite_config();
}

bus_error_t get_sta_attribs(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int index, vap_index = 0, i;
    char extension[64] = { 0 };
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_vap_info_map_t *vap_map;
    wifi_sta_conn_info_t sta_conn_info;
    memset(&sta_conn_info, 0, sizeof(wifi_sta_conn_info_t));
    wifi_interface_name_t *l_interface_name;
    mac_address_t l_bssid = { 0 };
    memset(l_bssid, 0, sizeof(l_bssid));

    if (name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }
    wifi_util_dbg_print(WIFI_CTRL, "%s bus property=%s\n", __FUNCTION__, name);

    sscanf(name, "Device.WiFi.STA.%d.%s", &index, extension);
    if (index > getNumberRadios()) {
        wifi_util_error_print(WIFI_CTRL, "%s Invalid index %d\n", __FUNCTION__, index);
        return bus_error_invalid_operation;
    }

    vap_map = &mgr->radio_config[(index - 1)].vaps.vap_map;
    vap_index = get_sta_vap_index_for_radio(&mgr->hal_cap.wifi_prop, index - 1);

    if (strcmp(extension, "Connection.Status") == 0) {
        for (i = 0; i < vap_map->num_vaps; i++) {
            if (vap_map->vap_array[i].vap_index == vap_index) {
                sta_conn_info.connect_status = vap_map->vap_array[i].u.sta_info.conn_status;
                memcpy(sta_conn_info.bssid, vap_map->vap_array[i].u.sta_info.bssid,
                    sizeof(vap_map->vap_array[i].u.sta_info.bssid));
                break;
            }
        }

        uint32_t bytes_size = sizeof(wifi_sta_conn_info_t);
        p_data->data_type = bus_data_type_bytes;
        p_data->raw_data.bytes = malloc(bytes_size);
        if (p_data->raw_data.bytes == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, bytes_size);
            return bus_error_out_of_resources;
        }
        memcpy(p_data->raw_data.bytes, &sta_conn_info, bytes_size);
        p_data->raw_data_len = bytes_size;

    } else if (strcmp(extension, "Bssid") == 0) {
        for (i = 0; i < vap_map->num_vaps; i++) {
            if (vap_map->vap_array[i].vap_index == vap_index) {
                memcpy(l_bssid, vap_map->vap_array[i].u.sta_info.bssid, sizeof(l_bssid));
                break;
            }
        }

        uint32_t bytes_size = sizeof(mac_address_t);
        p_data->data_type = bus_data_type_bytes;
        p_data->raw_data.bytes = malloc(bytes_size);
        if (p_data->raw_data.bytes == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, bytes_size);
            return bus_error_out_of_resources;
        }
        memcpy(p_data->raw_data.bytes, l_bssid, bytes_size);
        p_data->raw_data_len = bytes_size;

    } else if (strcmp(extension, "InterfaceName") == 0) {
        l_interface_name = get_interface_name_for_vap_index(vap_index, &mgr->hal_cap.wifi_prop);
        if(l_interface_name == NULL)
            return bus_error_invalid_operation;
        uint32_t bytes_size = (strlen(*l_interface_name) + 1);
        p_data->data_type = bus_data_type_string;
        p_data->raw_data.bytes = malloc(bytes_size);
        if (p_data->raw_data.bytes == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, bytes_size);
            return bus_error_out_of_resources;
        }
        strncpy(p_data->raw_data.bytes, *l_interface_name, bytes_size);
        p_data->raw_data_len = bytes_size;
    }

    return bus_error_success;
}

bus_error_t set_sta_attribs(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    UNREFERENCED_PARAMETER(p_data);

    if (name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d handler\r\n", __FUNCTION__, __LINE__);
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: setHandler1 called: property=%s\n", __func__, __LINE__,
        name);
    return bus_error_success;
}

bus_error_t events_STAtable_removerowhandler(char const *rowName)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    ctrl->sta_tree_instance_num--;

    wifi_util_info_print(WIFI_CTRL, "%s() called:\n\t rowName=%s: instance_num:%d\n", __func__,
        rowName, ctrl->sta_tree_instance_num);

    return bus_error_success;
}

bus_error_t events_STAtable_addrowhandler(char const *tableName, char const *aliasName,
    uint32_t *instNum)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: tableAddRowHandler1 called. tableName=%s, aliasName=%s\n",
        __FUNCTION__, __LINE__, tableName, aliasName);

    *instNum = ++ctrl->sta_tree_instance_num;
    wifi_util_dbg_print(WIFI_CTRL,"%s:%d instance_num:%d\r\n",__func__, __LINE__, ctrl->sta_tree_instance_num);

    return bus_error_success;
}

bus_error_t ignite_table_removerowhandler(char const *rowName)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    ctrl->ignite_tree_instance_num--;

    wifi_util_info_print(WIFI_CTRL, "%s() called:\n\t rowName=%s: instance_num:%d\n", __func__,
        rowName, ctrl->ignite_tree_instance_num);

    return bus_error_success;
}

bus_error_t ignite_table_addrowhandler(char const *tableName, char const *aliasName,
    uint32_t *instNum)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: tableAddRowHandler1 called. tableName=%s, aliasName=%s\n",
        __FUNCTION__, __LINE__, tableName, aliasName);

    *instNum = ++ctrl->ignite_tree_instance_num;
    wifi_util_dbg_print(WIFI_CTRL,"%s:%d instance_num:%d\r\n",__func__, __LINE__, ctrl->ignite_tree_instance_num);

    return bus_error_success;
}

static event_bus_element_t *events_getEventElement(char *eventName)
{
    int i;
    event_bus_element_t *event;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    int count = queue_count(ctrl->events_bus_data.events_bus_queue);

    if (count == 0) {
        return NULL;
    }

    for (i = 0; i < count; i++) {
        event = queue_peek(ctrl->events_bus_data.events_bus_queue, i);
        if ((event != NULL) && (strncmp(event->name, eventName, MAX_EVENT_NAME_SIZE) == 0)) {
            return event;
        }
    }
    return NULL;
}

bus_error_t eventSubHandler(char *eventName, bus_event_sub_action_t action,
    int32_t interval, bool *autoPublish)
{
    *autoPublish = false;
    wifi_util_dbg_print(WIFI_CTRL,
        "%s:%d eventSubHandler called: action=%s\n eventName=%s autoPublish:%d interval:%d\n",
        __func__, __LINE__, action == bus_event_action_subscribe ? "subscribe" : "unsubscribe",
        eventName, *autoPublish, interval);

    unsigned int idx = 0;
    int ret = 0, scan_mode = WIFI_RADIO_SCAN_MODE_ONCHAN;
    event_bus_element_t *event;
    char *telemetry_start = NULL;
    char *telemetry_cancel = NULL;
    char tmp[128] = { 0 };
    unsigned int vap_array_index;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    events_bus_data_t *events_bus_data = &(ctrl->events_bus_data);
    wifi_monitor_data_t *data = NULL;
    const char *wifi_log = "/rdklogs/logs/WiFilog.txt.0";

    pthread_mutex_lock(&events_bus_data->events_bus_lock);
    event = events_getEventElement((char *)eventName);
    if (event != NULL) {
        switch (event->type) {
        case wifi_event_monitor_diagnostics:
            idx = event->idx;
            getVAPArrayIndexFromVAPIndex((unsigned int)idx - 1, &vap_array_index);
            if (action == bus_event_action_subscribe) {
                if (interval < MIN_DIAG_INTERVAL) {
                    get_formatted_time(tmp);
                    wifi_util_dbg_print(WIFI_CTRL, "WiFi_DiagData_SubscriptionFailed %d\n", idx);
                    write_to_file(wifi_log, "%s WiFi_DiagData_SubscriptionFailed %d\n", tmp, idx);

                    pthread_mutex_unlock(&events_bus_data->events_bus_lock);
                    wifi_util_dbg_print(WIFI_CTRL, "Exit %s: Event %s\n", __FUNCTION__, eventName);
                    return bus_error_general;
                }
                if (events_bus_data->diag_events_json_buffer[vap_array_index] == NULL) {
                    memset(tmp, 0, sizeof(tmp));
                    get_formatted_time(tmp);
                    events_bus_data->diag_events_json_buffer[vap_array_index] = (char *)malloc(
                        CLIENTDIAG_JSON_BUFFER_SIZE * (sizeof(char)) * BSS_MAX_NUM_STATIONS);
                    if (events_bus_data->diag_events_json_buffer[vap_array_index] == NULL)
                        if (events_bus_data->diag_events_json_buffer[vap_array_index] == NULL) {
                            wifi_util_dbg_print(WIFI_CTRL, "WiFi_DiagData_SubscriptionFailed %d\n",
                                idx);
                            write_to_file(wifi_log, "%s WiFi_DiagData_SubscriptionFailed %d\n", tmp,
                                idx);
                            pthread_mutex_unlock(&events_bus_data->events_bus_lock);
                            wifi_util_dbg_print(WIFI_CTRL, "Exit %s: Event %s\n", __FUNCTION__,
                                eventName);
                            return bus_error_general;
                        }
                    memset(events_bus_data->diag_events_json_buffer[vap_array_index], 0,
                        (CLIENTDIAG_JSON_BUFFER_SIZE * (sizeof(char)) * BSS_MAX_NUM_STATIONS));
                    snprintf(events_bus_data->diag_events_json_buffer[vap_array_index],
                        CLIENTDIAG_JSON_BUFFER_SIZE * (sizeof(char)) * BSS_MAX_NUM_STATIONS,
                        "{"
                        "\"Version\":\"1.0\","
                        "\"AssociatedClientsDiagnostics\":["
                        "{"
                        "\"VapIndex\":\"%d\","
                        "\"AssociatedClientDiagnostics\":[]"
                        "}"
                        "]"
                        "}",
                        idx);
                }
                memset(tmp, 0, sizeof(tmp));
                get_formatted_time(tmp);
                wifi_util_dbg_print(WIFI_CTRL, "WiFi_DiagData_SubscriptionStarted %d\n", idx);
                write_to_file(wifi_log, "%s WiFi_DiagData_SubscriptionStarted %d\n", tmp, idx);

                event->num_subscribers++;
                event->subscribed = TRUE;

                // unlock event mutex before updating monitor data to avoid deadlock
                pthread_mutex_unlock(&events_bus_data->events_bus_lock);

                ret = diagdata_set_interval(interval, idx - 1);

                if (ret == RETURN_ERR) {
                    wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to send event %s\n",
                        __FUNCTION__, __LINE__, eventName);
                    return bus_error_general;
                }

                wifi_util_dbg_print(WIFI_CTRL, "Exit %s: Event %s\n", __FUNCTION__, eventName);
                return bus_error_success;
            } else {
                memset(tmp, 0, sizeof(tmp));
                get_formatted_time(tmp);
                wifi_util_dbg_print(WIFI_CTRL, "WiFi_DiagData_SubscriptionCancelled %d\n", idx);
                write_to_file(wifi_log, "%s WiFi_DiagData_SubscriptionCancelled %d\n", tmp, idx);

                event->num_subscribers--;
                if (event->num_subscribers == 0) {
                    event->subscribed = FALSE;
                    if (events_bus_data->diag_events_json_buffer[vap_array_index] != NULL) {
                        free(events_bus_data->diag_events_json_buffer[vap_array_index]);
                        events_bus_data->diag_events_json_buffer[vap_array_index] = NULL;
                    }
                    // unlock event mutex before updating monitor data to avoid deadlock
                    pthread_mutex_unlock(&events_bus_data->events_bus_lock);

                    ret = diagdata_set_interval(0, idx - 1);

                    if (ret == RETURN_ERR) {
                        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to send event %s\n",
                            __FUNCTION__, __LINE__, eventName);
                        return bus_error_general;
                    }
                    wifi_util_dbg_print(WIFI_CTRL, "Exit %s: Event %s\n", __FUNCTION__, eventName);
                    return bus_error_success;
                }
            }
            break;

        case wifi_event_monitor_connect:
        case wifi_event_monitor_disconnect:
        case wifi_event_monitor_deauthenticate:
            idx = event->idx;
            if (event->type == wifi_event_monitor_connect) {
                telemetry_start = "WiFi_deviceConnected_SubscriptionStarted";
                telemetry_cancel = "WiFi_deviceConnected_SubscriptionCancelled";
            } else if (event->type == wifi_event_monitor_disconnect) {
                telemetry_start = "WiFi_deviceDisconnected_SubscriptionStarted";
                telemetry_cancel = "WiFi_deviceDisconnected_SubscriptionCancelled";
            } else {
                telemetry_start = "WiFi_deviceDeauthenticated_SubscriptionStarted";
                telemetry_cancel = "WiFi_deviceDeauthenticated_SubscriptionCancelled";
            }
            if (action == bus_event_action_subscribe) {
                event->num_subscribers++;
                memset(tmp, 0, sizeof(tmp));
                get_formatted_time(tmp);
                write_to_file(wifi_log, "%s %s %d\n", tmp, telemetry_start, idx);
                wifi_util_dbg_print(WIFI_CTRL, "%s %d\n", telemetry_start, idx);
                event->subscribed = TRUE;
            } else {
                wifi_util_dbg_print(WIFI_CTRL, "%s  %d\n", telemetry_cancel, idx);
                memset(tmp, 0, sizeof(tmp));
                get_formatted_time(tmp);
                write_to_file(wifi_log, "%s %s %d\n", tmp, telemetry_cancel, idx);
                event->num_subscribers--;
                if (event->num_subscribers == 0) {
                    event->subscribed = FALSE;
                }
            }
            break;

        case wifi_event_monitor_get_radiostats_onchan:
        case wifi_event_monitor_get_radiostats_offchan:
        case wifi_event_monitor_get_radiostats_fullchan:
        case wifi_event_monitor_get_neighborstats_onchan:
        case wifi_event_monitor_get_neighborstats_offchan:
        case wifi_event_monitor_get_neighborstats_fullchan:
            data = (wifi_monitor_data_t *)malloc(sizeof(wifi_monitor_data_t));
            if (data == NULL) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d data allocation failed\n", __func__,
                    __LINE__);
                pthread_mutex_unlock(&events_bus_data->events_bus_lock);
                return bus_error_general;
            }
            memset(data, 0, sizeof(wifi_monitor_data_t));

            if (event->type == wifi_event_monitor_get_radiostats_onchan ||
                event->type == wifi_event_monitor_get_neighborstats_onchan) {
                scan_mode = WIFI_RADIO_SCAN_MODE_ONCHAN;
            } else if (event->type == wifi_event_monitor_get_radiostats_offchan ||
                event->type == wifi_event_monitor_get_neighborstats_offchan) {
                scan_mode = WIFI_RADIO_SCAN_MODE_OFFCHAN;
            } else if (event->type == wifi_event_monitor_get_radiostats_fullchan ||
                event->type == wifi_event_monitor_get_neighborstats_fullchan) {
                scan_mode = WIFI_RADIO_SCAN_MODE_FULL;
            }
            if (strstr(eventName, "ChannelStats")) {
                data->u.collect_stats.stats_type = mon_stats_type_radio_channel_stats;
            } else {
                data->u.collect_stats.stats_type = mon_stats_type_neighbor_stats;
            }
            data->u.collect_stats.radio_index = (event->idx) - 1;
            data->u.collect_stats.scan_mode = scan_mode;
            wifi_util_info_print(WIFI_CTRL, "%s:%d action=%s\n scan_mode=%d\n eventName=%s\n",
                __func__, __LINE__,
                action == bus_event_action_subscribe ? "subscribe" : "unsubscribe",
                data->u.collect_stats.scan_mode, eventName);
            if (action == bus_event_action_subscribe) {
                event->num_subscribers++;
                event->subscribed = TRUE;
                data->u.collect_stats.is_event_subscribed = true;
                push_event_to_monitor_queue(data, wifi_event_monitor_set_subscribe, NULL);
            } else {
                event->num_subscribers--;
                if (event->num_subscribers == 0) {
                    event->subscribed = FALSE;
                    data->u.collect_stats.is_event_subscribed = false;
                    push_event_to_monitor_queue(data, wifi_event_monitor_set_subscribe, NULL);
                }
            }
            if (data != NULL) {
                free(data);
                data = NULL;
            }
            break;
        case wifi_event_monitor_get_assocdevice_stats:
            data = (wifi_monitor_data_t *)malloc(sizeof(wifi_monitor_data_t));
            if (data == NULL) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d data allocation failed\n", __func__,
                    __LINE__);
                pthread_mutex_unlock(&events_bus_data->events_bus_lock);
                return bus_error_general;
            }
            memset(data, 0, sizeof(wifi_monitor_data_t));
            data->u.collect_stats.stats_type = mon_stats_type_associated_device_stats;
            data->u.collect_stats.vap_index = (event->idx) - 1;
            wifi_util_info_print(WIFI_CTRL, "%s:%d action=%s\n eventName=%s vap_index %d\n",
                __func__, __LINE__,
                action == bus_event_action_subscribe ? "subscribe" : "unsubscribe", eventName,
                data->u.collect_stats.vap_index);
            if (action == bus_event_action_subscribe) {
                event->num_subscribers++;
                event->subscribed = TRUE;
                data->u.collect_stats.is_event_subscribed = true;
                push_event_to_monitor_queue(data, wifi_event_monitor_set_subscribe, NULL);
            } else {
                event->num_subscribers--;
                if (event->num_subscribers == 0) {
                    event->subscribed = FALSE;
                    data->u.collect_stats.is_event_subscribed = false;
                    push_event_to_monitor_queue(data, wifi_event_monitor_set_subscribe, NULL);
                }
            }
            if (data != NULL) {
                free(data);
                data = NULL;
            }
            break;
        case wifi_event_monitor_get_radiodiag_stats:
        case wifi_event_monitor_get_radio_temperature:
            data = (wifi_monitor_data_t *)malloc(sizeof(wifi_monitor_data_t));
            if (data == NULL) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d data allocation failed\n", __func__,
                    __LINE__);
                pthread_mutex_unlock(&events_bus_data->events_bus_lock);
                return bus_error_general;
            }
            memset(data, 0, sizeof(wifi_monitor_data_t));
            if (strstr(eventName, "RadioDiagnosticStats")) {
                data->u.collect_stats.stats_type = mon_stats_type_radio_diagnostic_stats;
            } else {
                data->u.collect_stats.stats_type = mon_stats_type_radio_temperature;
            }
            data->u.collect_stats.radio_index = (event->idx) - 1;
            wifi_util_info_print(WIFI_CTRL, "%s:%d action=%s\n eventName=%s radio_index %d\n",
                __func__, __LINE__,
                action == bus_event_action_subscribe ? "subscribe" : "unsubscribe", eventName,
                data->u.collect_stats.radio_index);
            if (action == bus_event_action_subscribe) {
                event->num_subscribers++;
                event->subscribed = TRUE;
                data->u.collect_stats.is_event_subscribed = true;
                push_event_to_monitor_queue(data, wifi_event_monitor_set_subscribe, NULL);
            } else {
                event->num_subscribers--;
                if (event->num_subscribers == 0) {
                    event->subscribed = FALSE;
                    data->u.collect_stats.is_event_subscribed = false;
                    push_event_to_monitor_queue(data, wifi_event_monitor_set_subscribe, NULL);
                }
            }
            if (data != NULL) {
                free(data);
                data = NULL;
            }
            break;
        case wifi_event_monitor_action_frame:
            idx = event->idx;
            wifi_util_info_print(WIFI_CTRL, "%s:%d action=%s\n eventName=%s idx %d\n", __func__,
                __LINE__, action == bus_event_action_subscribe ? "subscribe" : "unsubscribe",
                eventName, idx);
            if (action == bus_event_action_subscribe) {
                event->num_subscribers++;
                event->subscribed = TRUE;
            } else {
                event->num_subscribers--;
                if (event->num_subscribers == 0) {
                    event->subscribed = FALSE;
                }
            }
            break;
        default:
            wifi_util_dbg_print(WIFI_CTRL, "%s(): Invalid event type\n", __FUNCTION__);
            break;
        }
    }
    pthread_mutex_unlock(&events_bus_data->events_bus_lock);
    wifi_util_dbg_print(WIFI_CTRL, "Exit %s: Event %s\n", __FUNCTION__, eventName);
    return bus_error_success;
}

bus_error_t ap_get_handler(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int idx = 0;
    int ret;
    bus_error_t status = bus_error_success;
    unsigned int vap_array_index;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    events_bus_data_t *events_bus_data = &(ctrl->events_bus_data);

    if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    pthread_mutex_lock(&events_bus_data->events_bus_lock);
    wifi_util_dbg_print(WIFI_CTRL, "%s(): %s\n", __FUNCTION__, name);

    ret = sscanf(name, "Device.WiFi.AccessPoint.%d.X_RDK_DiagData", &idx);
    if (ret == 1 && idx > 0 && idx <= MAX_VAP) {
        getVAPArrayIndexFromVAPIndex((unsigned int)idx - 1, &vap_array_index);
        if (events_bus_data->diag_events_json_buffer[vap_array_index] != NULL) {

            uint32_t str_len = strlen(events_bus_data->diag_events_json_buffer[vap_array_index]) + 1;
            p_data->data_type = bus_data_type_string;
            p_data->raw_data.bytes = malloc(str_len);
            if (p_data->raw_data.bytes == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                    __LINE__, str_len);
                pthread_mutex_unlock(&events_bus_data->events_bus_lock);
                return bus_error_out_of_resources;
            }
            strncpy((char *)p_data->raw_data.bytes, events_bus_data->diag_events_json_buffer[vap_array_index], str_len);
            p_data->raw_data_len = str_len;

        } else {
            // unlock event mutex before updating monitor data to avoid deadlock
            pthread_mutex_unlock(&events_bus_data->events_bus_lock);
            char *harvester_buf[MAX_VAP];
            harvester_buf[vap_array_index] = (char *)malloc(
                CLIENTDIAG_JSON_BUFFER_SIZE * (sizeof(char)) * BSS_MAX_NUM_STATIONS);
            if (harvester_buf[vap_array_index] == NULL) {
                wifi_util_error_print(WIFI_CTRL, "%s %d Memory allocation failed\n", __func__,
                    __LINE__);
                return bus_error_general;
            }
            wifi_util_error_print(WIFI_CTRL, "%s %d vap index : %u\n", __func__, __LINE__,
                vap_array_index);
            int res = harvester_get_associated_device_info(vap_array_index, harvester_buf);
            if (res < 0) {
                wifi_util_error_print(WIFI_CTRL, "%s %d Associated Device Info collection failed\n",
                    __func__, __LINE__);
                if (harvester_buf[vap_array_index] != NULL) {
                    wifi_util_error_print(WIFI_CTRL, "%s %d Freeing Harvester Memory\n", __func__,
                        __LINE__);
                    free(harvester_buf[vap_array_index]);
                    harvester_buf[vap_array_index] = NULL;
                }
                return bus_error_general;
            }
            pthread_mutex_lock(&events_bus_data->events_bus_lock);

            uint32_t str_len = strlen(harvester_buf[vap_array_index]) + 1;
            p_data->data_type = bus_data_type_string;
            p_data->raw_data.bytes = malloc(str_len);
            if (p_data->raw_data.bytes == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                    __LINE__, str_len);
                pthread_mutex_unlock(&events_bus_data->events_bus_lock);
                return bus_error_out_of_resources;
            }
            strncpy((char *)p_data->raw_data.bytes, harvester_buf[vap_array_index], str_len);
            p_data->raw_data_len = str_len;

            if (harvester_buf[vap_array_index] != NULL) {
                free(harvester_buf[vap_array_index]);
                harvester_buf[vap_array_index] = NULL;
            }
        }

        pthread_mutex_unlock(&events_bus_data->events_bus_lock);
        return status;
    }

    pthread_mutex_unlock(&events_bus_data->events_bus_lock);
    return bus_error_invalid_input;
}

bus_error_t ap_get_interop_details(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int idx = 0;
    int ret;
    unsigned int num_of_radios = getNumberRadios();
if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }
wifi_util_dbg_print(WIFI_CTRL, "%s(): %s\n", __FUNCTION__, name);
uint32_t str_len;
ret = sscanf(name, "Device.WiFi.AccessPoint.%d.InteropDetails", &idx);
    if (ret == 1 && idx > 0 && idx <= num_of_radios * MAX_NUM_VAP_PER_RADIO) {
        wifi_front_haul_bss_t *vap_bss =  Get_wifi_object_bss_parameter(idx - 1);
        if(vap_bss->enabled){
            str_len = strlen((char*)vap_bss->interop_info) + 1;
            p_data->data_type = bus_data_type_string;
            p_data->raw_data.bytes = malloc(str_len);
            if (p_data->raw_data.bytes == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, str_len);
             return bus_error_out_of_resources;
            }
            strcpy((char *)p_data->raw_data.bytes, (char*)vap_bss->interop_info);
            p_data->raw_data_len = str_len;
        }
        else
        {
            wifi_util_dbg_print(WIFI_CTRL, "%s(): else case\n", __FUNCTION__);
       }
    }
    wifi_util_dbg_print(WIFI_CTRL, "%s(): exit\n", __FUNCTION__);
    return bus_error_success;
}


bus_error_t ap_get_radius_connected_endpoint(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int idx = 0;
    int ret;
    unsigned int num_of_radios = getNumberRadios();

    if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s(): %s\n", __FUNCTION__, name);

    uint32_t str_len;

    ret = sscanf(name, "Device.WiFi.AccessPoint.%d.Security.ConnectedRadiusEndpoint", &idx);
    if (ret == 1 && idx > 0 && idx <= num_of_radios * MAX_NUM_VAP_PER_RADIO) {
        wifi_front_haul_bss_t *vap_bss =  Get_wifi_object_bss_parameter(idx - 1);
        if(((vap_bss != NULL) && vap_bss->enabled && (isVapHotspotSecure5g(idx - 1) || isVapHotspotSecure6g(idx - 1) || isVapHotspotOpen5g(idx - 1) || isVapHotspotOpen6g(idx - 1)))){
#ifndef WIFI_HAL_VERSION_3_PHASE2
            str_len = strlen((char*)vap_bss->security.u.radius.connectedendpoint) + 1;
            p_data->data_type = bus_data_type_string;
            p_data->raw_data.bytes = malloc(str_len);
            if (p_data->raw_data.bytes == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, str_len);
             return bus_error_out_of_resources;
            }
            strcpy((char *)p_data->raw_data.bytes, (char*)vap_bss->security.u.radius.connectedendpoint);
            p_data->raw_data_len = str_len;
#else
            char temp_str[45] = {0};
            getIpStringFromAdrress(temp_str,&vap_bss->security.u.radius.connectedendpoint);
            str_len = strlen(temp_str)+1;
            p_data->data_type = bus_data_type_string;
            p_data->raw_data.bytes = malloc(str_len);
            if (p_data->raw_data.bytes == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, str_len);
             return bus_error_out_of_resources;
            }
            strncpy((char *)p_data->raw_data.bytes, temp_str,sizeof(temp_str)-1);
            p_data->raw_data_len = str_len;
#endif
        }
        else
        {
            str_len = strlen("0.0.0.0") + 1;
            p_data->data_type = bus_data_type_string;
            p_data->raw_data.bytes = malloc(str_len);
            if (p_data->raw_data.bytes == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
                __LINE__, str_len);
             return bus_error_out_of_resources;
            }
            strncpy((char *)p_data->raw_data.bytes, "0.0.0.0", str_len);
            p_data->raw_data_len = str_len;
        }
    }
    wifi_util_dbg_print(WIFI_CTRL, "%s(): exit\n", __FUNCTION__);
    return bus_error_success;
}

bus_error_t ap_table_addrowhandler(char const *tableName, char const *aliasName,
    uint32_t *instNum)
{
    UNREFERENCED_PARAMETER(aliasName);

    static int instanceCounter = 1;
    wifi_mgr_t *mgr = get_wifimgr_obj();

    event_bus_element_t *event;
    unsigned int vap_index;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    vap_index = VAP_INDEX(mgr->hal_cap, (instanceCounter - 1)) + 1;
    *instNum = vap_index;
    instanceCounter++;

    wifi_util_dbg_print(WIFI_CTRL, "%s(): %s %d\n", __FUNCTION__, tableName, *instNum);

    pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);

    // Device.WiFi.AccessPoint.{i}.X_RDK_deviceConnected
    event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
    if (event != NULL) {
        sprintf(event->name, "Device.WiFi.AccessPoint.%d.X_RDK_deviceConnected", *instNum);
        event->idx = vap_index;
        event->type = wifi_event_monitor_connect;
        event->subscribed = FALSE;
        event->num_subscribers = 0;
        queue_push(ctrl->events_bus_data.events_bus_queue, event);
    }

    // Device.WiFi.AccessPoint.{i}.X_RDK_deviceDisconnected
    event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
    if (event != NULL) {
        sprintf(event->name, "Device.WiFi.AccessPoint.%d.X_RDK_deviceDisconnected", *instNum);
        event->idx = vap_index;
        event->type = wifi_event_monitor_disconnect;
        event->subscribed = FALSE;
        event->num_subscribers = 0;
        queue_push(ctrl->events_bus_data.events_bus_queue, event);
    }
    // Device.WiFi.AccessPoint.{i}.X_RDK_deviceDeauthenticated
    event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
    if (event != NULL) {
        sprintf(event->name, "Device.WiFi.AccessPoint.%d.X_RDK_deviceDeauthenticated", *instNum);
        event->idx = vap_index;
        event->type = wifi_event_monitor_deauthenticate;
        event->subscribed = FALSE;
        event->num_subscribers = 0;
        queue_push(ctrl->events_bus_data.events_bus_queue, event);
    }

    // Device.WiFi.AccessPoint.{i}.X_RDK_DiagData
    event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
    if (event != NULL) {
        sprintf(event->name, "Device.WiFi.AccessPoint.%d.X_RDK_DiagData", *instNum);
        event->idx = vap_index;
        event->type = wifi_event_monitor_diagnostics;
        event->subscribed = FALSE;
        event->num_subscribers = 0;
        queue_push(ctrl->events_bus_data.events_bus_queue, event);
    }

    event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
    if (event != NULL) {
        sprintf(event->name, "Device.WiFi.AccessPoint.%d.Security.ConnectedRadiusEndpoint", *instNum);
        event->idx = vap_index;
        event->type =  wifi_event_radius_fallback_and_failover;
        event->subscribed = FALSE;
        event->num_subscribers = 0;
        queue_push(ctrl->events_bus_data.events_bus_queue, event);
    }

    event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
    if (event != NULL) {
        sprintf(event->name, "Device.WiFi.AccessPoint.%d.InteropDetails", *instNum);
        event->idx = vap_index;
        event->type =  wifi_event_radius_eap_failure;
        event->subscribed = FALSE;
        event->num_subscribers = 0;
        queue_push(ctrl->events_bus_data.events_bus_queue, event);
    }

    event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
    if (event != NULL) {
        sprintf(event->name, "Device.WiFi.AccessPoint.%d.RawFrame.Mgmt.Action.Rx", *instNum);
        event->idx = vap_index;
        event->type = wifi_event_monitor_action_frame;
        event->subscribed = FALSE;
        event->num_subscribers = 0;
        queue_push(ctrl->events_bus_data.events_bus_queue, event);
    }

    pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
    wifi_util_dbg_print(WIFI_CTRL, "%s(): exit\n", __FUNCTION__);

    return bus_error_success;
}


static bus_error_t stats_table_addrowhandler(char const *tableName, char const *aliasName,
    uint32_t *instNum)
{
    UNREFERENCED_PARAMETER(aliasName);

    event_bus_element_t *event;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_mgr_t *mgr = get_wifimgr_obj();
    unsigned int vap_index;

    pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);

    if (strstr(tableName, "AccessPoint")) {
        static int instanceCounter = 1;
        vap_index = VAP_INDEX(mgr->hal_cap, (instanceCounter - 1)) + 1;

        *instNum = vap_index;
        instanceCounter++;

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name, "Device.WiFi.CollectStats.AccessPoint.%d.AssociatedDeviceStats",
                *instNum);
            event->idx = vap_index;
            event->type = wifi_event_monitor_get_assocdevice_stats;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }
    } else {
        static int instanceCounter = 1;

        *instNum = instanceCounter;
        instanceCounter++;
        wifi_util_dbg_print(WIFI_CTRL, "%s(): %s %d\n", __FUNCTION__, tableName, *instNum);

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.on_channel.ChannelStats", *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_radiostats_onchan;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.off_channel.ChannelStats", *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_radiostats_offchan;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.full_channel.ChannelStats", *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_radiostats_fullchan;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.on_channel.NeighborStats", *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_neighborstats_onchan;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.off_channel.NeighborStats", *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_neighborstats_offchan;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name,
                "Device.WiFi.CollectStats.Radio.%d.ScanMode.full_channel.NeighborStats", *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_neighborstats_fullchan;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name, "Device.WiFi.CollectStats.Radio.%d.RadioDiagnosticStats",
                *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_radiodiag_stats;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }

        event = (event_bus_element_t *)malloc(sizeof(event_bus_element_t));
        if (event != NULL) {
            sprintf(event->name, "Device.WiFi.CollectStats.Radio.%d.RadioTemperatureStats",
                *instNum);
            event->idx = *instNum;
            event->type = wifi_event_monitor_get_radio_temperature;
            event->subscribed = FALSE;
            event->num_subscribers = 0;
            wifi_util_dbg_print(WIFI_CTRL, "%s: EventName is %s\n", __func__, event->name);
            queue_push(ctrl->events_bus_data.events_bus_queue, event);
        }
    }
    pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
    wifi_util_dbg_print(WIFI_CTRL, "%s(): exit\n", __FUNCTION__);

    return bus_error_success;
}

bus_error_t ap_table_removerowhandler(char const *rowName)
{
    int i = 0;
    event_bus_element_t *event;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    int count = queue_count(ctrl->events_bus_data.events_bus_queue);

    wifi_util_dbg_print(WIFI_CTRL, "%s(): %s\n", __FUNCTION__, rowName);

    pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);

    while (i < count) {
        event = queue_peek(ctrl->events_bus_data.events_bus_queue, i);
        if ((event != NULL) && (strstr(event->name, rowName) != NULL)) {
            wifi_util_dbg_print(WIFI_CTRL, "%s():event remove from queue %s\n", __FUNCTION__,
                event->name);
            event = queue_remove(ctrl->events_bus_data.events_bus_queue, i);
            if (event) {
                free(event);
            }
            count--;
        } else {
            i++;
        }
    }

    pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);

    return bus_error_success;
}

static bus_error_t stats_table_removerowhandler(char const *rowName)
{
    int i = 0;
    event_bus_element_t *event;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    int count = queue_count(ctrl->events_bus_data.events_bus_queue);
    wifi_util_dbg_print(WIFI_CTRL, "%s(): %s\n", __FUNCTION__, rowName);

    pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);

    while (i < count) {
        event = queue_peek(ctrl->events_bus_data.events_bus_queue, i);
        if ((event != NULL) && (strstr(event->name, rowName) != NULL)) {
            wifi_util_dbg_print(WIFI_CTRL, "%s():event remove from queue %s\n", __FUNCTION__,
                event->name);
            event = queue_remove(ctrl->events_bus_data.events_bus_queue, i);
            if (event) {
                free(event);
            }
            count--;
        } else {
            i++;
        }
    }

    pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);

    return bus_error_success;
}

static BOOL events_getSubscribed(char *eventName)
{
    int i;
    event_bus_element_t *event;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);
    int count = queue_count(ctrl->events_bus_data.events_bus_queue);

    if (count == 0) {
        pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
        return FALSE;
    }

    for (i = 0; i < count; i++) {
        event = queue_peek(ctrl->events_bus_data.events_bus_queue, i);
        if ((event != NULL) && (strncmp(event->name, eventName, MAX_EVENT_NAME_SIZE) == 0)) {
            pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
            return event->subscribed;
        }
    }
    pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
    return FALSE;
}

int events_bus_publish(wifi_event_t *evt)
{
    char eventName[MAX_EVENT_NAME_SIZE];
    int rc;
    unsigned int vap_array_index;
    uint32_t len = 0;
    raw_data_t data;
    uint8_t freq_frame_data[sizeof(wifi_frame_t) + MAX_FRAME_SZ];

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if (evt == NULL) {
        wifi_util_info_print(WIFI_CTRL, "%s(): Input arguements is NULL\n", __FUNCTION__);
        return 0;
    }

    if (evt->sub_type != wifi_event_monitor_csi) {
        wifi_util_info_print(WIFI_CTRL, "%s(): bus_event_publish_fn Event %s\n", __FUNCTION__,
            wifi_event_subtype_to_string(evt->sub_type));
    }

    switch (evt->sub_type) {
    case wifi_event_monitor_diagnostics:
        sprintf(eventName, "Device.WiFi.AccessPoint.%d.X_RDK_DiagData",
            evt->u.mon_data->ap_index + 1);
        getVAPArrayIndexFromVAPIndex((unsigned int)evt->u.mon_data->ap_index, &vap_array_index);
        if (ctrl->events_bus_data.diag_events_json_buffer[vap_array_index] != NULL) {
            pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);
            len = strlen(ctrl->events_bus_data.diag_events_json_buffer[vap_array_index]);
            memset(&data, 0, sizeof(raw_data_t));
            data.data_type = bus_data_type_string;
            data.raw_data.bytes =
                (void *)ctrl->events_bus_data.diag_events_json_buffer[vap_array_index];
            data.raw_data_len = len;

            rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, eventName, &data);
            pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
            if (rc != bus_error_success) {
                wifi_util_error_print(WIFI_CTRL, "%s(): bus_event_publish_fn Event failed: %d\n",
                    __FUNCTION__, rc);
            } else {
                wifi_util_dbg_print(WIFI_CTRL, "%s(): device_diagnostics Event %s %s \n",
                    __FUNCTION__, wifi_event_subtype_to_string(evt->sub_type), eventName);
            }
        }
        break;
    case wifi_event_monitor_connect:
    case wifi_event_monitor_disconnect:
    case wifi_event_monitor_deauthenticate:
        if (evt->sub_type == wifi_event_monitor_connect) {
            sprintf(eventName, "Device.WiFi.AccessPoint.%d.X_RDK_deviceConnected",
                evt->u.mon_data->ap_index + 1);
        } else if (evt->sub_type == wifi_event_monitor_disconnect) {
            sprintf(eventName, "Device.WiFi.AccessPoint.%d.X_RDK_deviceDisconnected",
                evt->u.mon_data->ap_index + 1);
        } else {
            sprintf(eventName, "Device.WiFi.AccessPoint.%d.X_RDK_deviceDeauthenticated",
                evt->u.mon_data->ap_index + 1);
        }
        if (events_getSubscribed(eventName) == TRUE) {
            pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);
            memset(&data, 0, sizeof(raw_data_t));
            data.data_type = bus_data_type_bytes;
            data.raw_data.bytes = evt->u.mon_data->u.dev.sta_mac;
            data.raw_data_len = sizeof(evt->u.mon_data->u.dev.sta_mac);

            rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, eventName, &data);
            pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
            if (rc != bus_error_success) {
                wifi_util_error_print(WIFI_CTRL, "%s(): bus_event_publish_fn Event failed: %d\n",
                    __FUNCTION__, rc);
            } else {
                wifi_util_dbg_print(WIFI_CTRL, "%s(): Event - %s %s \n", __FUNCTION__,
                    wifi_event_subtype_to_string(evt->sub_type), eventName);
            }
        }
        break;
    case wifi_event_monitor_action_frame:
        sprintf(eventName, "Device.WiFi.AccessPoint.%d.RawFrame.Mgmt.Action.Rx",
            evt->u.mon_data->ap_index + 1);
        if (events_getSubscribed(eventName) == TRUE) {
            pthread_mutex_lock(&ctrl->events_bus_data.events_bus_lock);
            memset(&data, 0, sizeof(raw_data_t));
            data.data_type = bus_data_type_bytes;
            
            // Put wifi_frame_t at the start of the frame data
            memset(freq_frame_data, 0, sizeof(wifi_frame_t) + MAX_FRAME_SZ);
            memcpy(freq_frame_data, &evt->u.mon_data->u.msg.frame, sizeof(wifi_frame_t));
            ((wifi_frame_t*)freq_frame_data)->data = NULL; // Clear pointer before sending over bus
            memcpy(&freq_frame_data[sizeof(wifi_frame_t)], evt->u.mon_data->u.msg.data,
                evt->u.mon_data->u.msg.frame.len);

            data.raw_data.bytes = (void *)freq_frame_data;
            data.raw_data_len = evt->u.mon_data->u.msg.frame.len + sizeof(wifi_frame_t);

            rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, eventName, &data);
            pthread_mutex_unlock(&ctrl->events_bus_data.events_bus_lock);
            if (rc != bus_error_success) {
                wifi_util_error_print(WIFI_CTRL, "%s(): bus_event_publish_fn Event failed: %d\n",
                    __FUNCTION__, rc);
            } else {
                wifi_util_dbg_print(WIFI_CTRL, "%s(): Event - %s %s \n", __FUNCTION__,
                    wifi_event_subtype_to_string(evt->sub_type), eventName);
            }
        }
        break;
    default:
        wifi_util_dbg_print(WIFI_CTRL, "%s(): Invalid event type\n", __FUNCTION__);
        break;
    }

    return 0;
}

bus_error_t get_client_assoc_request_multi(char const* methodName, bus_data_prop_t *inParams,
    bus_data_prop_t *outParams, void *asyncHandle)
{
    (void)methodName;
    (void)asyncHandle;

    sta_data_t *sta;
    unsigned int vap_index = 0;
    frame_data_t tmp_data;
    frame_data_t *l_data;
    unsigned int len;
    char vapname[32] = { 0 };
    bm_client_assoc_req mac_addr;
    wifi_platform_property_t *prop = NULL;
    wifi_monitor_t *mon_data = get_wifi_monitor();

    unsigned char *pTmp;

    pTmp = inParams->value.raw_data.bytes;
    len = inParams->value.raw_data_len;

    if(pTmp == NULL || inParams->value.data_type != bus_data_type_bytes) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d object not found:0x%x for vap_index:\r\n",
            __func__, __LINE__, inParams->value.data_type);
        return bus_error_destination_not_found;
    }

    if (len > sizeof(mac_addr)) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d invalid input length %u for client assoc request, expected %u\r\n",
            __func__, __LINE__, len, sizeof(mac_addr));
        return bus_error_invalid_input;
    }

    memcpy(&mac_addr, pTmp, len);
    wifi_util_dbg_print(WIFI_CTRL, "%s %d mac : %s ifname : %s\n", __func__, __LINE__, mac_addr.mac_addr, mac_addr.if_name); 
    memset(&tmp_data, 0, sizeof(tmp_data));
    prop = (wifi_platform_property_t *)get_wifi_hal_cap_prop();
    convert_ifname_to_vapname(prop, mac_addr.if_name, vapname, sizeof(vapname));
    vap_index = convert_vap_name_to_index(prop, vapname);
    hash_map_t *sta_map = get_sta_data_map(vap_index);

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d %s,%svap_index:%d\r\n", __func__, __LINE__,
        mac_addr.mac_addr, mac_addr.if_name, vap_index);
    if (sta_map != NULL) {
        pthread_mutex_lock(&mon_data->data_lock);
        sta = (sta_data_t *)hash_map_get(sta_map, mac_addr.mac_addr);
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d , sta_map is null  \n", __func__, __LINE__);
        return bus_error_invalid_input;
    }
    if (sta != NULL) {
        if (sta->assoc_frame_data.msg_data.frame.len != 0) {
            wifi_util_dbg_print(WIFI_CTRL,
                "%s:%d bus_namespace_publish event:%s for vap_index:%d\r\n", __func__, __LINE__,
                ACCESSPOINT_ASSOC_REQ_EVENT, vap_index);
            memcpy(&tmp_data, &sta->assoc_frame_data.msg_data, sizeof(frame_data_t));
            pthread_mutex_unlock(&mon_data->data_lock);
            l_data = &tmp_data;
        } else {
            wifi_util_info_print(WIFI_CTRL,
                "%s:%d assoc req frame not found for vap_index:%d: sta_mac:%s time:%ld\r\n",
                __func__, __LINE__, vap_index, mac_addr.mac_addr,
                sta->assoc_frame_data.frame_timestamp);
            pthread_mutex_unlock(&mon_data->data_lock);
            return bus_error_invalid_input;
        }
    } else {
        pthread_mutex_unlock(&mon_data->data_lock);
        wifi_util_info_print(WIFI_CTRL, "%s:%d , sta is null  \n", __func__, __LINE__);
        return bus_error_invalid_input;
    }

    uint32_t output_len = (sizeof(l_data->frame) + l_data->frame.len);

    outParams->value.data_type = bus_data_type_bytes;
    outParams->value.raw_data.bytes = malloc(output_len);
    if (outParams->value.raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d memory allocation is failed:%d\r\n",__func__,
            __LINE__, output_len);
        return bus_error_out_of_resources;
    }
    memset(outParams->value.raw_data.bytes, '\0', output_len);
    memcpy(outParams->value.raw_data.bytes, (uint8_t *)l_data, output_len);

    outParams->value.raw_data_len = output_len;
    outParams->is_data_set = true;
    outParams->status = bus_error_success;
    outParams->ref_count = 1;
    outParams->next_data = NULL;
    wifi_util_dbg_print(WIFI_CTRL, "%s %d Length updated as %u\n", __func__, __LINE__, outParams->value.raw_data_len);

    if (outParams->value.raw_data.bytes == NULL) {
        wifi_util_info_print(WIFI_CTRL, "%s %d output bytes were NULL\n", __func__, __LINE__);
    }
    return bus_error_success;
}

bus_error_t send_action_frame(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int len = 0;
    char *pTmp = NULL;
    unsigned int idx = 0;
    int ret;
    unsigned int num_of_radios = getNumberRadios();

    if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_element_name_missing;
    }

    if (p_data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: event:%s NULL payload\n",
            __func__, __LINE__, name);
        return bus_error_invalid_input;
    }

    if ((p_data->data_type != bus_data_type_bytes)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d wrong bus data_type:%x\n", __func__, __LINE__,
            p_data->data_type);
        return bus_error_invalid_input;
    }

    pTmp = (char *)p_data->raw_data.bytes;
    if (pTmp == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: event:%s NULL payload\n",
            __func__, __LINE__, name);
        return bus_error_invalid_input;
    }

    ret = sscanf(name, "Device.WiFi.AccessPoint.%d.RawFrame.Mgmt.Action.Tx", &idx);
    if (ret != 1 || idx > num_of_radios * MAX_NUM_VAP_PER_RADIO) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid index : %s\r\n", __func__, __LINE__, name);
        return bus_error_invalid_event;
    }

    len = p_data->raw_data_len;
    if (len <= sizeof(action_frame_params_t) ||
         len - sizeof(action_frame_params_t) > MAX_FRAME_SZ) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d invalid frame payload len:%u\r\n", __func__, __LINE__, len);
        return bus_error_invalid_input;
    }

    push_event_to_ctrl_queue((char *)pTmp, len, wifi_event_type_command,
        wifi_event_type_send_action_frame, NULL);

    return bus_error_success;
}

bus_error_t set_force_vap_apply(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int idx = 0;
    int ret;
    bool force_apply = false;
    webconfig_subdoc_data_t *data;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    unsigned int num_of_radios = getNumberRadios();
    unsigned int vap_array_index;
    unsigned int radio_index;
    int subdoc_type;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_invalid_input;
    }

    if (p_data->data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d-%s wrong bus data_type:%x\n", __func__,
            __LINE__, name, p_data->data_type);
        return bus_error_invalid_input;
    }

    force_apply = p_data->raw_data.b;
    if (force_apply == false) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid force apply option\r\n", __func__,
            __LINE__);
        return bus_error_invalid_input;
    }

    ret = sscanf(name, "Device.WiFi.AccessPoint.%d.ForceApply", &idx);
    if ((ret == 1) && (idx > 0) && isVapRepurposed(idx - 1)) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: %s: repurposed vap created again\n", __func__,
            __LINE__, name);
        if (push_event_to_ctrl_queue(&idx, sizeof(idx), wifi_event_type_webconfig,
                wifi_event_webconfig_repurposed_vap_force_apply, NULL) != RETURN_OK) {
            return bus_error_general;
        }
        return bus_error_success;
    }
    if (ret == 1 && idx > 0 && idx <= num_of_radios * MAX_NUM_VAP_PER_RADIO) {
        data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
        if (data == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Malloc failed for name %s\n", __func__,
                __LINE__, name);
            return bus_error_invalid_input;
        }

        memset(data, 0, sizeof(webconfig_subdoc_data_t));
        memcpy((unsigned char *)&data->u.decoded.radios, (unsigned char *)&mgr->radio_config,
            getNumberRadios() * sizeof(rdk_wifi_radio_t));
        memcpy((unsigned char *)&data->u.decoded.config, (unsigned char *)&mgr->global_config,
            sizeof(wifi_global_config_t));
        memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap,
            sizeof(wifi_hal_capability_t));
        data->u.decoded.num_radios = num_of_radios;

        vap_array_index = convert_vap_index_to_vap_array_index(&mgr->hal_cap.wifi_prop,
            (unsigned int)idx - 1);
        if (vap_array_index == UINT_MAX) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid vap_radio_index\n", __func__,
                __LINE__);
            free(data);
            return bus_error_invalid_input;
        }
        radio_index = getRadioIndexFromAp((unsigned int)idx - 1);

        data->u.decoded.radios[radio_index].vaps.rdk_vap_array[vap_array_index].force_apply =
            force_apply;

        get_subdoc_type_name_from_ap_index(idx - 1, &subdoc_type);

        if (webconfig_encode(&ctrl->webconfig, data, subdoc_type) != webconfig_error_none) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Error in encoding radio stats\n", __func__,
                __LINE__);
            free(data);
            return bus_error_invalid_input;
        }

        push_event_to_ctrl_queue((const cJSON *)data->u.encoded.raw,
            (strlen(data->u.encoded.raw) + 1), wifi_event_type_webconfig,
            wifi_event_webconfig_set_data_force_apply, NULL);
        free(data);
        return bus_error_success;
    }
    wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid name : %s\r\n", __func__, __LINE__, name);

    return bus_error_invalid_input;
}

int set_repurposed_vap_enable(bool enable)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    webconfig_subdoc_data_t *data;

    if (getRepurposeTargetVapIndex() < 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: no vap to repurpose\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Malloc failed for name %s\n", __func__, __LINE__,
            WIFI_REPURPOSED_VAP_ENABLE);
        return RETURN_ERR;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d: %s set to %d, target vap_index:%d\n", __func__,
        __LINE__, WIFI_REPURPOSED_VAP_ENABLE, enable, getRepurposeTargetVapIndex());
    if (encode_repurposed_vap_request(ctrl, enable, data) != RETURN_OK) {
        free(data);
        return RETURN_ERR;
    }

    push_event_to_ctrl_queue(data->u.encoded.raw, strlen(data->u.encoded.raw),
        wifi_event_type_webconfig, wifi_event_webconfig_set_data, NULL);
    webconfig_data_free(data);
    free(data);

    return RETURN_OK;
}

int encode_repurposed_vap_request(wifi_ctrl_t *ctrl, bool enable, webconfig_subdoc_data_t *data)
{
    webconfig_init_subdoc_data(data);
    data->u.decoded.repurposed_vap = enable ? webconfig_repurposed_vap_enable : webconfig_repurposed_vap_disable;
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_private) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Error in encoding private subdoc\n", __func__, __LINE__);
        webconfig_data_free(data);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

static struct {
    pthread_once_t once;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    bool waiting;
    bool enable;
    bool done;
    bool applied;
} g_repurposed_request = { .once = PTHREAD_ONCE_INIT, .lock = PTHREAD_MUTEX_INITIALIZER };

static void repurposed_vap_request_init(void)
{
    pthread_condattr_t attr;

    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&g_repurposed_request.cond, &attr);
    pthread_condattr_destroy(&attr);
}

int apply_repurposed_vap_request(bool enable, unsigned int timeout_sec)
{
    struct timespec ts;
    int ret;

    pthread_once(&g_repurposed_request.once, repurposed_vap_request_init);
    pthread_mutex_lock(&g_repurposed_request.lock);
    g_repurposed_request.waiting = true;
    g_repurposed_request.enable = enable;
    g_repurposed_request.done = false;
    pthread_mutex_unlock(&g_repurposed_request.lock);

    if (push_event_to_ctrl_queue(&enable, sizeof(enable), wifi_event_type_webconfig,
            wifi_event_webconfig_repurposed_vap_request, NULL) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: %s request not queued\n", __func__, __LINE__,
            enable ? "enable" : "disable");
        pthread_mutex_lock(&g_repurposed_request.lock);
        g_repurposed_request.waiting = false;
        pthread_mutex_unlock(&g_repurposed_request.lock);
        return RETURN_ERR;
    }

    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += timeout_sec;
    pthread_mutex_lock(&g_repurposed_request.lock);
    while (!g_repurposed_request.done) {
        if (pthread_cond_timedwait(&g_repurposed_request.cond, &g_repurposed_request.lock,
                &ts) != 0) {
            break;
        }
    }
    if (!g_repurposed_request.done) {
        ret = ETIMEDOUT;
    } else {
        ret = g_repurposed_request.applied ? RETURN_OK : RETURN_ERR;
    }
    g_repurposed_request.waiting = false;
    pthread_mutex_unlock(&g_repurposed_request.lock);

    wifi_util_info_print(WIFI_CTRL, "%s:%d: %s request of the %s subdoc: %s\n", __func__, __LINE__,
        enable ? "enable" : "disable", WIFI_REPURPOSED_VAP_SUBDOC,
        (ret == RETURN_OK)     ? "applied" :
            (ret == ETIMEDOUT) ? "not applied in time" :
                                 "failed");
    return ret;
}

bool repurposed_vap_request_waited(bool enable)
{
    bool waited;

    pthread_once(&g_repurposed_request.once, repurposed_vap_request_init);
    pthread_mutex_lock(&g_repurposed_request.lock);
    waited = g_repurposed_request.waiting && !g_repurposed_request.done &&
        (g_repurposed_request.enable == enable);
    pthread_mutex_unlock(&g_repurposed_request.lock);
    return waited;
}

void repurposed_vap_request_done(bool enable, bool applied)
{
    pthread_once(&g_repurposed_request.once, repurposed_vap_request_init);
    pthread_mutex_lock(&g_repurposed_request.lock);
    if (g_repurposed_request.waiting && !g_repurposed_request.done &&
        (g_repurposed_request.enable == enable)) {
        g_repurposed_request.done = true;
        g_repurposed_request.applied = applied;
        pthread_cond_signal(&g_repurposed_request.cond);
    }
    pthread_mutex_unlock(&g_repurposed_request.lock);
}

void register_endpoint_components(wifi_ctrl_t *ctrl)
{
    int rc = bus_error_success;
    int num_elements;
    bus_data_element_t data_elements[] = {
                         { WIFI_ENDPOINT_CONNECT_STATUS, bus_element_type_method,
                                    { get_endpoint_status,NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },

                         { WIFI_ENDPOINT_ENABLE_CHECK, bus_element_type_method,
                                    { get_endpoint_enable, set_endpoint_enable, NULL, NULL, NULL,NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_boolean, true, 0, 0, 0, NULL } },
     };
     num_elements = (sizeof(data_elements) / sizeof(bus_data_element_t));
     rc = get_bus_descriptor()->bus_reg_data_element_fn(&ctrl->handle,data_elements, num_elements);
     if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s %dbus: bus_regDataElements failed\n", __FUNCTION__, __LINE__);
        return;
     }
     wifi_util_error_print(WIFI_CTRL, "%s:%d To check whether the WAN receive status event\n", __func__, __LINE__);
     rc = 0;
     rc = publish_endpoint_status(ctrl, STA_STATUS_DISCONNECTED);
     if (rc == 0) {
         wifi_util_error_print(WIFI_CTRL, "%s:%d Endpoint status published successfully. Hence enabling the endpoint\n", __func__, __LINE__);
         bool ep_enable_after_restart = true;
         raw_data_t data;
         memset(&data, 0, sizeof(raw_data_t));
         data.data_type = bus_data_type_boolean;
         data.raw_data.b = ep_enable_after_restart;

         rc = get_bus_descriptor()->bus_set_fn(&ctrl->handle, WIFI_ENDPOINT_ENABLE_CHECK, &data);
         if (rc != bus_error_success) {
	     wifi_util_error_print(WIFI_CTRL, "bus: bus_set_fn with error rc:%d\n", rc);
	 }
     } else {
         wifi_util_error_print(WIFI_CTRL, "%s:%d EndPoint status not subscribed by WAN manager\n", __func__, __LINE__);
     }
     wifi_util_dbg_print(WIFI_CTRL, "%s %d bus: bus_regDataElements done\n", __FUNCTION__, __LINE__);
     return;
}

bus_error_t get_NaSta(char const* methodName, bus_data_prop_t *inParams,
    bus_data_prop_t *outParams, void *asyncHandle)
{
    (void)asyncHandle;
    unsigned vap_idx;
    char *json_str = NULL;
    char *enriched_str = NULL;
    cJSON *json = NULL;
    int ret;

    if (methodName == NULL || inParams == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid input parameters\r\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }

    if (inParams->value.data_type != bus_data_type_string || inParams->value.raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid input data type:0x%x\r\n",
            __func__, __LINE__, inParams->value.data_type);
        return bus_error_invalid_input;
    }

    ret = sscanf(methodName, "Device.WiFi.AccessPoint.%u.X_RDKCENTRAL-COM_GetNaSta", &vap_idx);
    if (ret != 1 || vap_idx < 1 || vap_idx > MAX_VAP) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid vap index %u\r\n", __func__, __LINE__, vap_idx);
        return bus_error_destination_not_found;
    }

    json_str = (char *)inParams->value.raw_data.bytes;

    /* Parse the incoming JSON and inject vap_index (0-based) */
    json = cJSON_Parse(json_str);
    if (json == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to parse JSON input\r\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }
    /* VapIndex comes from methodName only; drop any caller-supplied copy, since
       the decoder reads the first match. */
    while (cJSON_HasObjectItem(json, "VapIndex")) {
        cJSON_DeleteItemFromObject(json, "VapIndex");
    }
    cJSON_AddNumberToObject(json, "VapIndex", vap_idx - 1);
    enriched_str = cJSON_PrintUnformatted(json);
    cJSON_Delete(json);

    if (enriched_str == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to serialize JSON\r\n", __func__, __LINE__);
        return bus_error_out_of_resources;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d NaSta query for vap %u, pushing to ctrl queue\r\n",
        __func__, __LINE__, vap_idx);

    if (push_event_to_ctrl_queue(enriched_str, (strlen(enriched_str) + 1),
        wifi_event_type_webconfig, wifi_event_webconfig_set_data_nasta, NULL) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to push NaSta query to ctrl queue\r\n", __func__, __LINE__);
        cJSON_free(enriched_str);
        return bus_error_out_of_resources;
    }

    cJSON_free(enriched_str);
    enriched_str = NULL;

    /* Return an ack so the synchronous RBUS invoke succeeds;
       the actual NaSta response is published asynchronously via
       Device.WiFi.EM.NaStaResponse event. */
    if (outParams != NULL) {
        char *ack = strdup("{\"Status\":\"Accepted\"}");
        if (ack == NULL) {
            return bus_error_out_of_resources;
        }

        outParams->value.data_type = bus_data_type_string;
        outParams->value.raw_data.bytes = ack;
        outParams->value.raw_data_len = strlen(ack) + 1;
        outParams->is_data_set = true;
        outParams->status = bus_error_success;
        outParams->ref_count = 1;
        outParams->next_data = NULL;
    }

    return bus_error_success;
}

void bus_register_handlers(wifi_ctrl_t *ctrl)
{
    int rc = bus_error_success;
    char *component_name = "WifiCtrl";
    int num_of_radio = getNumberRadios();
    int num_of_vaps = getTotalNumberVAPs();
    int num_elements;
    bus_data_element_t dataElements[] = {
                                { WIFI_WEBCONFIG_DOC_DATA_SOUTH, bus_element_type_method,
                                    { NULL, webconfig_set_subdoc, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_DOC_DATA_NORTH, bus_element_type_method,
                                    { NULL, NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_INIT_DATA, bus_element_type_method,
                                    { webconfig_init_data_get_subdoc, NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_INIT_DML_DATA, bus_element_type_method,
                                    { webconfig_get_dml_subdoc, NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_GET_ASSOC, bus_element_type_method,
                                    { get_assoc_clients_data, NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_IGNITE_NAMESPACE, bus_element_type_table,
                                    { NULL, NULL, ignite_table_addrowhandler, ignite_table_removerowhandler, eventSubHandler, NULL}, slow_speed, num_of_radio,
                                    { bus_data_type_object, false, 0, 0, 0, NULL } },
                                { WIFI_IGNITE_MIN_CHUTIL_THRESHOLD, bus_element_type_property,
                                    { get_ignite_attributes, set_ignite_attributes, NULL, NULL, NULL, NULL}, slow_speed, num_of_radio,
                                    { bus_data_type_uint8, false, 0, 0, 0, NULL } },
                                { WIFI_IGNITE_MAX_CHUTIL_THRESHOLD, bus_element_type_property,
                                    { get_ignite_attributes, set_ignite_attributes, NULL, NULL, NULL, NULL}, slow_speed, num_of_radio,
                                    { bus_data_type_uint8, false, 0, 0, 0, NULL } },
                                { WIFI_IGNITE_SNR_THRESHOLD, bus_element_type_property,
                                    { get_ignite_attributes, set_ignite_attributes, NULL, NULL, NULL, NULL}, slow_speed, num_of_radio,
                                    { bus_data_type_uint8, false, 0, 0, 0, NULL } },
                                { WIFI_IGNITE_SNR_DIFFERENCE, bus_element_type_property,
                                    { get_ignite_attributes, set_ignite_attributes, NULL, NULL, NULL, NULL}, slow_speed, num_of_radio,
                                    { bus_data_type_uint8, false, 0, 0, 0, NULL } },
                                { WIFI_IGNITE_APPLY_CONFIG, bus_element_type_property,
                                    { NULL, apply_ignite_config, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_boolean, false, 0, 0, 0, NULL } },
                                { WIFI_STA_NAMESPACE, bus_element_type_table,
                                    { NULL, NULL, events_STAtable_addrowhandler, events_STAtable_removerowhandler, eventSubHandler, NULL}, slow_speed, num_of_radio,
                                    { bus_data_type_object, false, 0, 0, 0, NULL } }, 
			                    { WIFI_STA_CONNECT_STATUS, bus_element_type_property,
                                    { get_sta_attribs, set_sta_attribs, NULL, NULL, eventSubHandler, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, true, 0, 0, 0, NULL } },
                                { WIFI_STA_INTERFACE_NAME, bus_element_type_property,
                                    { get_sta_attribs, set_sta_attribs, NULL, NULL, eventSubHandler, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_STA_CONNECTED_GW_BSSID, bus_element_type_property,
                                    { get_sta_attribs, set_sta_attribs, NULL, NULL, eventSubHandler, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, true, 0, 0, 0, NULL } },
                                { WIFI_BUS_WIFIAPI_COMMAND, bus_element_type_method,
                                    { NULL, set_wifiapi_command, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_BUS_WIFIAPI_RESULT, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, wifiapi_event_handler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_GET_CSI, bus_element_type_method,
                                    { NULL, NULL, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_GET_ACL, bus_element_type_method,
                                    { get_acl_device_data, NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_PRIVATE_VAP, bus_element_type_method,
                                    { NULL, get_private_vap, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_HOME_VAP, bus_element_type_method,
                                    { NULL, get_home_vap, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_IGNITEWIFI, bus_element_type_method,
                                    { NULL, get_ignitewifi, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_IGNITE_LQ_THRESHOLD, bus_element_type_method,
                                    { get_ignite_link_quality_threshold, set_ignite_link_quality_threshold, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_BUS_HOTSPOT_UP, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, hotspot_event_handler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_BUS_HOTSPOT_DOWN, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, hotspot_event_handler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_KICK_MAC, bus_element_type_method,
                                    { NULL, set_kickassoc_command, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_WEBCONFIG_GET_NULL_SUBDOC, bus_element_type_method,
                                    { get_null_subdoc_data, NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_STA_TRIGGER_DISCONNECTION, bus_element_type_method,
                                    { get_sta_disconnection, set_sta_disconnection, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_uint32, true, 0, 0, 0, NULL } },
                                { WIFI_STA_SELFHEAL_CONNECTION_TIMEOUT, bus_element_type_event,
                                    { get_sta_connection_timeout, NULL, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_boolean, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_TABLE, bus_element_type_table,
                                    { NULL, NULL, ap_table_addrowhandler, ap_table_removerowhandler,NULL, NULL}, slow_speed, num_of_vaps,
                                    { bus_data_type_object, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_DEV_CONNECTED, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_DEV_DISCONNECTED, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_DEV_DEAUTH,bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_RADIUS_CONNECTED_ENDPOINT, bus_element_type_method,
                                    { ap_get_radius_connected_endpoint, NULL, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false , 0, 0, 0, NULL } },
                                { WIFI_NOTIFY_INTEROP_DETAILS, bus_element_type_method,
                                    { ap_get_interop_details, NULL, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false , 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_DIAGDATA, bus_element_type_event,
                                    { ap_get_handler, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_FORCE_APPLY, bus_element_type_method,
                                    { NULL, set_force_vap_apply, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_boolean, true, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_RAWFRAME_MGMT_ACTION_RX, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, high_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_RAWFRAME_MGMT_ACTION_TX, bus_element_type_method,
                                    { NULL, send_action_frame, NULL, NULL, NULL, NULL}, high_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, true, 0, 0, 0, NULL } },
                                { ACCESSPOINT_ASSOC_REQ_EVENT, bus_element_type_method,
                                    { NULL, NULL, NULL, NULL, NULL, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_CLIENT_GET_ASSOC_REQ,bus_element_type_method,
                                    { NULL, NULL, NULL, NULL, NULL, get_client_assoc_request_multi}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, true, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_TABLE, bus_element_type_table,
                                    { NULL, NULL, stats_table_addrowhandler, stats_table_removerowhandler, NULL, NULL}, slow_speed, num_of_radio,
                                    { bus_data_type_object, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_RADIO_ON_CHANNEL_STATS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_RADIO_OFF_CHANNEL_STATS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_RADIO_FULL_CHANNEL_STATS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_NEIGHBOR_ON_CHANNEL_STATS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_NEIGHBOR_OFF_CHANNEL_STATS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_NEIGHBOR_FULL_CHANNEL_STATS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_RADIO_DIAGNOSTICS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_RADIO_TEMPERATURE, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_VAP_TABLE, bus_element_type_table,
                                    { NULL, NULL, stats_table_addrowhandler, stats_table_removerowhandler, NULL, NULL}, slow_speed, num_of_vaps,
                                    { bus_data_type_object, false, 0, 0, 0, NULL } },
                                { WIFI_COLLECT_STATS_ASSOC_DEVICE_STATS, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, slow_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_CSA_BEACON_FRAME_RECEIVED, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL}, high_speed, ZERO_TABLE,
                                    { bus_data_type_bytes, false, 0, 0, 0, NULL } },
                                { WIFI_ACCESSPOINT_GET_NASTA, bus_element_type_method,
                                    { NULL, NULL, NULL, NULL, NULL, get_NaSta }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, true, 0, 0, 0, NULL } },
                                { WIFI_NASTA_RESPONSE_EVENT, bus_element_type_event,
                                    { NULL, NULL, NULL, NULL, eventSubHandler, NULL }, slow_speed, ZERO_TABLE,
                                    { bus_data_type_string, false, 0, 0, 0, NULL } },
    };

    rc = get_bus_descriptor()->bus_open_fn(&ctrl->handle, component_name);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d bus: bus_open_fn open failed for component:%s, rc:%d\n",
             __func__, __LINE__, component_name, rc);
        return;
    }

    num_elements = (sizeof(dataElements) / sizeof(bus_data_element_t));
    rc = get_bus_descriptor()->bus_reg_data_element_fn(&ctrl->handle, dataElements, num_elements);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s bus: bus_regDataElements failed\n", __FUNCTION__);
    }

    /* WEI RFC namespace (Device.X_RDKCENTRAL-COM_WEI.*), table-driven so a new
     * WEI RFC parameter only needs one row in g_wei_param_table. */
    {
        bus_data_element_t weiElements[WEI_PARAM_TABLE_COUNT + 3] = { 0 };
        int wei_num_elements = register_wei_bus_elements(weiElements);

        rc = get_bus_descriptor()->bus_reg_data_element_fn(&ctrl->handle, weiElements, wei_num_elements);
        if (rc != bus_error_success) {
            wifi_util_error_print(WIFI_CTRL, "%s bus: WEI bus_regDataElements failed\n", __FUNCTION__);
        }
    }

    wifi_util_info_print(WIFI_CTRL, "%s bus: bus event register:[%s]:%s\r\n", __FUNCTION__,
        WIFI_STA_2G_VAP_CONNECT_STATUS, WIFI_STA_5G_VAP_CONNECT_STATUS);
    return;
}
