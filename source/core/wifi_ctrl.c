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

#include <stdio.h>
#include <stdbool.h>
#include "wifi_stubs.h"
#include "wifi_hal.h"
#include "wifi_hal_rdk_framework.h"
#include "wifi_ctrl.h"
#include "wifi_mgr.h"
#include "wifi_util.h"
#include "wifi_monitor.h"
#include "scheduler.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include "ieee80211.h"
#include "misc.h"
#include "util.h"
#define ONEWIFI_FR_FLAG  "/nvram/wifi/onewifi_factory_reset_flag"
#define WIFI_INIT_DATA_READY_FILE "/tmp/wifi_init_data_ready"
#include "run_qmgr.h"
#define EASYMESH_OFF_FLAG "/nvram/rdkb_user_easymesh_off"

#if defined(CONFIG_IEEE80211BE) && !defined(CONFIG_GENERIC_MLO)
#define MLO_RFC_NOTIFY_PARAM_COUNT 2
typedef struct mlo_rfc_status_params {
    bool last_mlo_rfc_enable;
    bool last_mlo_rfc_enable_notify_status_pending;
    bool param_notify_status[MLO_RFC_NOTIFY_PARAM_COUNT];
    int last_mlo_rfc_notify_task_id;
} mlo_rfc_status_params_t;

#endif

unsigned int get_Uptime(void);
unsigned int startTime[MAX_NUM_RADIOS];
#define BUF_SIZE              256
extern webconfig_error_t webconfig_ctrl_apply(webconfig_subdoc_t *doc, webconfig_subdoc_data_t *data);
void get_action_frame_evt_params(uint8_t *frame, uint32_t len, frame_data_t *mgmt_frame, wifi_event_subtype_t *evt_subtype);
int set_bus_bool_param(bus_handle_t *handle, const char *paramNames, bool data_value);
static void ctrl_queue_timeout_scheduler_tasks(wifi_ctrl_t *ctrl);
static int pending_states_webconfig_analyzer(void *arg);
static int bus_check_and_subscribe_events(void* arg);
static int sta_connectivity_selfheal(void* arg);
static int run_greylist_event(void *arg);
static int run_analytics_event(void* arg);

typedef struct {
    unsigned long long total_proc_time;
    unsigned long long total_cpu;
} motion_cpu_sample_t;

static bool g_motion_cpu_monitor_started = false;
static double g_motion_cpu_utilization = 0.0;
static pthread_mutex_t g_motion_cpu_lock = PTHREAD_MUTEX_INITIALIZER;

static int read_motion_cpu_sample(motion_cpu_sample_t *sample, pid_t pid)
{
    FILE *fp = NULL;
    char stat_path[64] = {0};
    char line[512] = {0};
    unsigned long long utime = 0, stime = 0;
    unsigned long long user = 0, nice = 0, system = 0, idle = 0;
    unsigned long long iowait = 0, irq = 0, softirq = 0, steal = 0;

    if (sample == NULL || pid <= 0) {
        return RETURN_ERR;
    }

    snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", (int)pid);
    fp = fopen(stat_path, "r");
    if (fp == NULL) {
        return RETURN_ERR;
    }

    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return RETURN_ERR;
    }
    fclose(fp);

    if (sscanf(line,
        "%*d (%*[^)]) %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu",
        &utime, &stime) != 2) {
        return RETURN_ERR;
    }
    sample->total_proc_time = utime + stime;

    fp = fopen("/proc/stat", "r");
    if (fp == NULL) {
        return RETURN_ERR;
    }

    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return RETURN_ERR;
    }
    fclose(fp);

    if (sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
        &user, &nice, &system, &idle, &iowait, &irq, &softirq, &steal) < 4) {
        return RETURN_ERR;
    }

    sample->total_cpu = user + nice + system + idle + iowait + irq + softirq + steal;
    return RETURN_OK;
}

static void* motion_process_cpu_monitor(void *arg)
{
    motion_cpu_sample_t prev = {0};
    motion_cpu_sample_t now = {0};
    bool has_prev = false;
    pid_t pid = getpid();
    long num_cpus = sysconf(_SC_NPROCESSORS_ONLN);

    if (num_cpus <= 0) {
        num_cpus = 1;
    }

    wifi_util_dbg_print(WIFI_SENSING, "%s: thread started for pid=%d num_cpus:%u\n", __func__,
        pid, num_cpus);

    while (true) {
        if (read_motion_cpu_sample(&now, pid) == RETURN_OK) {
            if (!has_prev) {
                prev = now;
                has_prev = true;
            } else {
                unsigned long long proc_delta = now.total_proc_time - prev.total_proc_time;
                unsigned long long total_delta = now.total_cpu - prev.total_cpu;
                double cpu_util = 0.0;

                if (total_delta != 0) {
                    cpu_util = 100.0 * ((double)proc_delta / (double)total_delta) * (double)num_cpus;
                }

                pthread_mutex_lock(&g_motion_cpu_lock);
                g_motion_cpu_utilization = cpu_util;
                pthread_mutex_unlock(&g_motion_cpu_lock);

                wifi_util_dbg_print(WIFI_SENSING, "%s: proc_delta:%llu total_delta:%llu "
                    "process cpu utilization %.4f%%\n", __func__, proc_delta, total_delta, cpu_util);
                prev = now;
            }
        }
        sleep(2);
    }

    return NULL;
}

static int start_motion_cpu_monitor_thread(void)
{
    pthread_t cpu_monitor_tid;

    if (g_motion_cpu_monitor_started) {
        return RETURN_OK;
    }

    if (pthread_create(&cpu_monitor_tid, NULL, motion_process_cpu_monitor, NULL) != 0) {
        wifi_util_error_print(WIFI_SENSING, "%s:%d cpu monitor thread create failed\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    pthread_detach(cpu_monitor_tid);
    g_motion_cpu_monitor_started = true;
    return RETURN_OK;
}

double wifi_ctrl_get_process_cpu_utilization(void)
{
    double cpu_util = 0.0;

    pthread_mutex_lock(&g_motion_cpu_lock);
    cpu_util = g_motion_cpu_utilization;
    pthread_mutex_unlock(&g_motion_cpu_lock);

    return cpu_util;
}

static int switch_dfs_channel(void *arg);
static void update_wifi_init_data_ready_file(wifi_ctrl_t *ctrl);
static void remove_wifi_init_data_ready_file(void);
void start_wifi_sched_timer(unsigned int, struct wifi_ctrl *ctrl, wifi_scheduler_type_t type);
void deinit_wifi_ctrl(wifi_ctrl_t *ctrl)
{
    remove_wifi_init_data_ready_file();

    if(ctrl->vif_apply_pending_queue != NULL) {
        queue_destroy(ctrl->vif_apply_pending_queue);
    }

    if(ctrl->queue != NULL) {
        queue_destroy(ctrl->queue);
    }

    if(ctrl->events_bus_data.events_bus_queue != NULL) {
        queue_destroy(ctrl->events_bus_data.events_bus_queue);
    }

    /*Deinitialize the scheduler*/
    if (ctrl->sched != NULL) {
        scheduler_deinit(&ctrl->sched);
    }

    pthread_mutexattr_destroy(&ctrl->attr);
    pthread_mutex_destroy(&ctrl->queue_lock);
    pthread_cond_destroy(&ctrl->cond);
    pthread_mutex_destroy(&ctrl->events_bus_data.events_bus_lock);
}

static int wifi_radio_set_enable(bool status)
{
    wifi_radio_operationParam_t *wifi_radio_oper_param = NULL;
    int ret = RETURN_OK;
    uint8_t index = 0;
    uint8_t num_of_radios = getNumberRadios();
    wifi_radio_operationParam_t *temp_wifi_radio_oper_param = NULL;

    temp_wifi_radio_oper_param = (wifi_radio_operationParam_t *)malloc(sizeof(wifi_radio_operationParam_t));
    if (temp_wifi_radio_oper_param == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    memset(temp_wifi_radio_oper_param, 0, sizeof(wifi_radio_operationParam_t));

    wifi_util_dbg_print(WIFI_CTRL,"%s:%d num_of_radios:%d\n", __func__, __LINE__, num_of_radios);
    for (index = 0; index < num_of_radios; index++) {
        wifi_radio_oper_param = (wifi_radio_operationParam_t *)get_wifidb_radio_map(index);
        if (wifi_radio_oper_param == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d wrong index for radio map: %d\n", __func__, __LINE__, index);
            free(temp_wifi_radio_oper_param);
            temp_wifi_radio_oper_param = NULL;
            return RETURN_ERR;
        }

        if (wifi_radio_oper_param->enable == false) {
            wifi_util_dbg_print(WIFI_CTRL,"%s:%d index: %d skip, wifi radio already disable:%d\n",
                            __func__, __LINE__, index, wifi_radio_oper_param->enable);
            continue;
        }

        memcpy(temp_wifi_radio_oper_param, wifi_radio_oper_param, sizeof(wifi_radio_operationParam_t));
        temp_wifi_radio_oper_param->enable = status;
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d index: %d radio enable status:%d\n", __func__, __LINE__, index, status);
        ret = wifi_hal_setRadioOperatingParameters(index, temp_wifi_radio_oper_param);
        if (ret != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d wifi radio parameter set failure: radio_index:%d\n", __func__, __LINE__, index);
        } else {
            wifi_util_info_print(WIFI_CTRL,"%s:%d wifi radio parameter set success: radio_index:%d\n", __func__, __LINE__, index);
        }

    }

    free(temp_wifi_radio_oper_param);
    temp_wifi_radio_oper_param = NULL;
    return ret;
}

int get_ap_index_from_clientmac(mac_address_t mac_addr)
{
    unsigned int r_itr = 0, v_itr = 0, vap_index = 0;
    rdk_wifi_vap_info_t *rdk_vap_info = NULL;
    assoc_dev_data_t *assoc_dev_data = NULL;
    wifi_vap_info_map_t *wifi_vap_map = NULL;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    mac_addr_str_t mac_str;

    if ((mgr == NULL) || (ctrl == NULL)) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d NULL pointers\n", __func__,__LINE__);
        return -1;
    }

    to_mac_str((unsigned char *)mac_addr, mac_str);
    for (r_itr = 0; r_itr < getNumberRadios(); r_itr++) {
        wifi_vap_map = get_wifidb_vap_map(r_itr);
        if (wifi_vap_map == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d NULL pointers\n", __func__,__LINE__);
            return -1;
        }
        for (v_itr = 0; v_itr < getMaxNumberVAPsPerRadio(r_itr); v_itr++) {
            vap_index = wifi_vap_map->vap_array[v_itr].vap_index;
            rdk_vap_info = get_wifidb_rdk_vap_info(vap_index);
            if (rdk_vap_info == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d NULL pointers\n", __func__,__LINE__);
                return -1;
            }
            pthread_mutex_lock(rdk_vap_info->associated_devices_lock);
            if (rdk_vap_info->associated_devices_map) {
                assoc_dev_data = hash_map_get(rdk_vap_info->associated_devices_map, mac_str);
                if (assoc_dev_data != NULL) {
                    if (!assoc_dev_data->dev_stats.cli_MLDEnable ||
                        (assoc_dev_data->dev_stats.cli_MLDEnable &&
                            assoc_dev_data->association_link)) {
                        pthread_mutex_unlock(rdk_vap_info->associated_devices_lock);
                        return vap_index;
                    }
                }
            }
            pthread_mutex_unlock(rdk_vap_info->associated_devices_lock);
        }
    }
    return -1;
}

void reset_wifi_radios(void)
{
    wifi_radio_set_enable(false);
    wifi_radio_set_enable(true);
}

unsigned int selfheal_event_publish_time(void)
{
     FILE *fp;
     char buff[64];
     char *ptr;

     if ((fp = fopen("/nvram/selfheal_event_publish_time", "r")) == NULL) {
         return 10; /* default is 10 minutes */
     }

     fgets(buff, 64, fp);
     if ((ptr = strchr(buff, '\n')) != NULL) {
         *ptr = 0;
     }
     fclose(fp);

     return atoi(buff) ? atoi(buff) : 1;
}

int reboot_device(void* arg)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)arg;
    bus_error_t rc;

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer\n", __func__, __LINE__);
        return TIMER_TASK_ERROR;
    }
    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s : Setting the reboot reason as ECO Mode Reboot and rebooting the device\n", __FUNCTION__);
    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle,
        "Device.DeviceInfo.X_RDKCENTRAL-COM_LastRebootReason", "ECO Mode Reboot");
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return TIMER_TASK_ERROR;
    }

    rc = get_bus_descriptor()->bus_set_string_fn(&ctrl->handle,
        "Device.X_CISCO_COM_DeviceControl.RebootDevice", "Device");
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: bus: bus_set_string_fn Failed %d\n", __func__,
            __LINE__, rc);
        return TIMER_TASK_ERROR;
    }

    return TIMER_TASK_COMPLETE;
}

void selfheal_event_publish(wifi_ctrl_t *ctrl)
{
    raw_data_t data;
    vap_svc_t *ext_svc;
    bus_error_t rc;

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL Pointer\n", __func__, __LINE__);
        return;
    }

    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    if (ext_svc != NULL) {
        ext_svc->u.ext.selfheal_status = true;

        memset(&data, 0, sizeof(raw_data_t));
        data.data_type = bus_data_type_boolean;
        data.raw_data.b = (bool)ext_svc->u.ext.selfheal_status;

        rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle,
            WIFI_STA_SELFHEAL_CONNECTION_TIMEOUT, &data);
        if (rc != bus_error_success) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d: bus: bus_event_publish_fn Event failed for event: %s\n", __func__, __LINE__,
                WIFI_STA_SELFHEAL_CONNECTION_TIMEOUT);
            ext_svc->u.ext.selfheal_status = false;
            return;
        }
    }
    return;
}

void sta_selfheal_handing(wifi_ctrl_t *ctrl, vap_svc_t *l_svc)
{
    if (ctrl->rf_status_down == true || ctrl->multiap_sta_enabled == true) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d Sta selfheal mode disabled, rf_status_down=%d, multiap_sta_enabled=%d\n",
            __func__, __LINE__, ctrl->rf_status_down, ctrl->multiap_sta_enabled);
        return;
    }
    static bool radio_reset_triggered = false;
    static unsigned int disconnected_time = 0;
    static unsigned int connection_timeout = 0;
    vap_svc_ext_t *ext;
    ext = &l_svc->u.ext;

    /* Reboot device is STA connection is unsuccessful */
    if ((ext != NULL) && (ext->conn_state != connection_state_connected)) {
        disconnected_time++;
        connection_timeout++;
        wifi_util_info_print(WIFI_CTRL,"%s:%d selfheal STA Connection Timeout  event publish time is set to %d minutes, disconnected_time:%d\n", __func__, __LINE__, selfheal_event_publish_time(), disconnected_time); 
        if ((disconnected_time * STA_CONN_RETRY_TIMEOUT) > (selfheal_event_publish_time() * 60)) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d selfheal: STA connection failed for %d minutes, publish selfheal "
                "connection timeout\n", __func__, __LINE__, selfheal_event_publish_time());
            /* publish selfheal STA Connection Timeout  device */
            selfheal_event_publish(ctrl);
            disconnected_time = 0;
            connection_timeout = 0;
        } else if (((disconnected_time * STA_CONN_RETRY_TIMEOUT) >= ((selfheal_event_publish_time() * 60) / 2)) &&
(radio_reset_triggered == false)) {
            reset_wifi_radios();
            radio_reset_triggered = true;
        } else if ((connection_timeout * STA_CONN_RETRY_TIMEOUT) >= MAX_CONNECTION_ALGO_TIMEOUT) {
            l_svc->event_fn(l_svc, wifi_event_type_exec, wifi_event_exec_timeout, vap_svc_event_none, NULL);
            connection_timeout = 0;
        }
    } else {
        radio_reset_triggered = false;
        disconnected_time = 0;
        connection_timeout = 0;
    }
}

bool is_sta_enabled(void)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_util_dbg_print(WIFI_CTRL,"[%s:%d] device mode:%d active_gw_check:%d and rf_status_down=%d\r\n",
       __func__, __LINE__, ctrl->network_mode, ctrl->active_gw_check,  ctrl->rf_status_down);
   return ((ctrl->network_mode == rdk_dev_mode_type_ext ||
              ctrl->network_mode == rdk_dev_mode_type_em_node || ctrl->active_gw_check == true || 
              ctrl->rf_status_down == true  || ctrl->multiap_sta_enabled == true) &&  ctrl->eth_bh_status == false);
}

void ctrl_queue_loop(wifi_ctrl_t *ctrl)
{
    struct timespec time_to_wait;
    int rc = 0;
    wifi_event_t *event = NULL;

    pthread_mutex_lock(&ctrl->queue_lock);
    while (ctrl->exit_ctrl == false) {

        /* Anchor the deadline on the previous scheduler run, not on the current
         * time: if event handling ran past the second boundary the deadline is
         * already due and the wait returns at once instead of skipping a run. */
        time_to_wait.tv_sec = ctrl->last_polled_time.tv_sec + ctrl->poll_period;
        time_to_wait.tv_nsec = 0;

        rc = 0;
        if (queue_count(ctrl->queue) == 0) {
            rc = pthread_cond_timedwait(&ctrl->cond, &ctrl->queue_lock, &time_to_wait);
        }

        if ((rc == 0) || (queue_count(ctrl->queue) != 0)) {
            while (queue_count(ctrl->queue)) {
                event = queue_pop(ctrl->queue);
                if (event == NULL) {
                    continue;
                }
                pthread_mutex_unlock(&ctrl->queue_lock);
                switch (event->event_type) {
                    case wifi_event_type_webconfig:
                        handle_webconfig_event(ctrl, event->u.core_data.msg, event->u.core_data.len, event->sub_type);
                        break;

                    case wifi_event_type_hal_ind:
                        handle_hal_indication(ctrl, event->u.core_data.msg, event->u.core_data.len, event->sub_type);
                        break;

                    case wifi_event_type_command:
                        handle_command_event(ctrl, event->u.core_data.msg, event->u.core_data.len, event->sub_type);
                        break;

                    case wifi_event_type_wifiapi:
                        handle_wifiapi_event(event->u.core_data.msg, event->u.core_data.len, event->sub_type);
                        break;

                    case wifi_event_type_monitor:
                        handle_monitor_event(ctrl, event->u.core_data.msg, event->u.core_data.len, event->sub_type);
                        // TODO: event 4 flood
                        // wifi_util_dbg_print(WIFI_CTRL,"[%s]: Received monitor Event %d\r\n",__FUNCTION__, event->event_type);
                        break;

                    default:
                        wifi_util_dbg_print(WIFI_CTRL,"[%s]:WIFI ctrl thread not supported this event %d\r\n",__FUNCTION__, event->event_type);
                        break;
                }

                if (event->event_type != wifi_event_type_webconfig) {
                    // now forward the event to apps manager
                    apps_mgr_event(&ctrl->apps_mgr, event);
                }

                destroy_wifi_event(event);

                pthread_mutex_lock(&ctrl->queue_lock);
            }
        } else if (rc == ETIMEDOUT) {
            pthread_mutex_unlock(&ctrl->queue_lock);
            clock_gettime(CLOCK_MONOTONIC, &ctrl->last_polled_time);

            /*
             * Using the below api, New timer tasks can be added to the scheduler
             *
             * int scheduler_add_timer_task(struct scheduler *sched, bool high_prio, int *id,
             *                                 int (*cb)(void *arg), void *arg, unsigned int interval_ms, unsigned int repetitions);
             *
             * Refer to source/utils/scheduler.h for more description regarding the scheduler api's.
             */

            /*Run the scheduler*/
            scheduler_execute(ctrl->sched, ctrl->last_polled_time, (ctrl->poll_period*1000));
            pthread_mutex_lock(&ctrl->queue_lock);
        } else {
            wifi_util_dbg_print(WIFI_CTRL,"RDK_LOG_WARN, WIFI %s: Invalid Return Status %d\n",__FUNCTION__,rc);
            continue;
        }
    }
    pthread_mutex_unlock(&ctrl->queue_lock);

    return;
}

int init_wifi_global_config(void)
{
    static bool wifi_global_param_init = false;
    if (wifi_global_param_init == true) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d wifi global params already initialized\r\n",__func__, __LINE__);
        return RETURN_OK;
    }
    if (RETURN_OK != get_misc_descriptor()->WiFi_InitGasConfig_fn()) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_WARN, RDKB_SYSTEM_BOOT_UP_LOG : CosaWifiInitialize - WiFi failed to Initialize GAS Configuration.\n");
        return RETURN_ERR;
    }

    wifi_global_param_init = true;
    return RETURN_OK;
}

unsigned int get_Uptime(void)
{
    FILE *fp = NULL;
    unsigned int upSecs = 0;

    fp = popen("/bin/cat /proc/uptime", "r");
    if (fp != NULL) {
        if (fscanf(fp, "%u", &upSecs) != 1) {
            wifi_util_error_print(WIFI_CTRL,"%s : failed to read uptime\n", __FUNCTION__);
        }
        wifi_util_dbg_print(WIFI_CTRL,"%s : upSecs=%u ......\n", __FUNCTION__, upSecs);
        pclose(fp);
    }
    return upSecs;
}

unsigned int dfs_fallback_channel(wifi_platform_property_t *wifi_prop, wifi_freq_bands_t wifi_band)
{
    unsigned int channel = 0;
    int non_dfs_channel_list_5g[] = {36, 40, 44, 48, 149, 153, 157, 161, 165};
    int num_channels = sizeof(non_dfs_channel_list_5g)/sizeof(non_dfs_channel_list_5g[0]);

    for (int i = 0; i < num_channels; i++) {
        if ((is_wifi_channel_valid(wifi_prop, wifi_band, non_dfs_channel_list_5g[i])) == RETURN_OK) {
            channel = non_dfs_channel_list_5g[i];
            break;
        }
    }
    wifi_util_info_print(WIFI_CTRL,"%s:%d DFS Fallback channel for band %d is %d\n", __func__, __LINE__, wifi_band, channel);
    return channel;
}

int start_radios(rdk_dev_mode_type_t mode, unsigned int radio_index)
{
    wifi_radio_operationParam_t *wifi_radio_oper_param = NULL;
    int ret = RETURN_OK;
    uint8_t index = 0;
    uint8_t num_of_radios = getNumberRadios();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_platform_property_t *wifi_prop =  (wifi_platform_property_t *) get_wifi_hal_cap_prop();

    wifi_util_info_print(WIFI_CTRL,"%s(): Start radios %d\n", __FUNCTION__, num_of_radios);
    //Check for the number of radios
    if (num_of_radios > MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_CTRL,"WIFI %s : Number of Radios %d exceeds supported %d Radios \n",__FUNCTION__, getNumberRadios(), MAX_NUM_RADIOS);
        return RETURN_ERR;
    }
    //Ensure RBUS event not missed in restart. Direct decode call as it is not conventional subdoc.
    void* keep_out_json = bus_get_keep_out_json();
    if (keep_out_json != NULL)
    { 
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d ACS KeepOut json_schema at boot up time = %s\n",__FUNCTION__,__LINE__,(char*)keep_out_json);
        process_acs_keep_out_channels_event((char*)keep_out_json);
        free(keep_out_json);
    }

    for (index = 0; index < num_of_radios; index++) {
        if (radio_index != WIFI_ALL_RADIO_INDICES && radio_index != index) {
            continue;
        }

        wifi_radio_oper_param = (wifi_radio_operationParam_t *)get_wifidb_radio_map(index);
        if (wifi_radio_oper_param == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:wrong index for radio map: %d\n",__FUNCTION__, index);
            return RETURN_ERR;
        }

        wifi_util_dbg_print(WIFI_CTRL,"%s:index: %d num_of_radios:%d\n",__FUNCTION__, index, num_of_radios);

        if((mode == rdk_dev_mode_type_ext) && (wifi_radio_oper_param->band == WIFI_FREQUENCY_2_4_BAND) && (wifi_radio_oper_param->channel != 1)) {
            wifi_radio_oper_param->channel = 1;
            wifi_util_dbg_print(WIFI_CTRL,"%s: initializing radio_index:%d with channel 1\n",__FUNCTION__, index);
        }

        ctrl->acs_pending[index] = false;
        if (wifi_radio_oper_param->autoChannelEnabled == true) {
            ctrl->acs_pending[index] = true;
            start_wifi_sched_timer(index, ctrl, wifi_acs_sched); //Starting the acs_scheduler
        }

        //In case of reboot/FR, Non DFS channel will be selected and radio will switch to DFS Channel after 1 min.
        if( (wifi_radio_oper_param->band == WIFI_FREQUENCY_5_BAND ) || ( wifi_radio_oper_param->band == WIFI_FREQUENCY_5L_BAND ) || ( wifi_radio_oper_param->band == WIFI_FREQUENCY_5H_BAND)) {
            if (wifi_radio_oper_param->channel >= 52 && wifi_radio_oper_param->channel <= 144) {
                if (mode == rdk_dev_mode_type_gw || mode == rdk_dev_mode_type_em_colocated_node) {
                    dfs_channel_data_t *dfs_channel_data = (dfs_channel_data_t *)malloc(
                        sizeof(dfs_channel_data_t));
                    memset(dfs_channel_data, 0, sizeof(dfs_channel_data_t));
                    dfs_channel_data->radio_index = index;
                    dfs_channel_data->dfs_channel = wifi_radio_oper_param->channel;
                    wifi_radio_oper_param->channel = 44;
                    if ((is_wifi_channel_valid(wifi_prop, wifi_radio_oper_param->band, wifi_radio_oper_param->channel)) != RETURN_OK) {
                        wifi_radio_oper_param->channel = dfs_fallback_channel(wifi_prop, wifi_radio_oper_param->band);
                    }
                    wifi_radio_oper_param->operatingClass = 1;
                    wifi_util_info_print(WIFI_CTRL,
                        "%s:%d Calling switch_dfs_channel for dfs_chan:%d \n", __func__, __LINE__,
                        dfs_channel_data->dfs_channel);
                    scheduler_add_timer_task(ctrl->sched, TRUE, NULL, switch_dfs_channel,
                        dfs_channel_data, (60 * 1000), 1, FALSE);
                } else {
                    wifi_radio_oper_param->channel = 36;
                    if ((is_wifi_channel_valid(wifi_prop, wifi_radio_oper_param->band, wifi_radio_oper_param->channel)) != RETURN_OK) {
                        wifi_radio_oper_param->channel = dfs_fallback_channel(wifi_prop, wifi_radio_oper_param->band);
                    }
                    wifi_radio_oper_param->operatingClass = 1;
                }
            }

            if (strcmp(wifi_radio_oper_param->radarDetected, " ")) {
                wifi_util_info_print(WIFI_CTRL,"%s:%d Triggering dfs_nop_start_timer for radar:%s \n",__func__, __LINE__, wifi_radio_oper_param->radarDetected);
                scheduler_add_timer_task(ctrl->sched, FALSE, NULL, dfs_nop_start_timer, NULL, (60 * 1000), 1, FALSE);
            }
        }

        if ((wifi_radio_oper_param->EcoPowerDown == false) && (wifi_prop->radio_presence[index] == false)) {
            wifi_util_error_print(WIFI_CTRL,"%s: !!!!-ALERT-!!!-Radio not present-!!!-Kernel driver interface down-!!!.Index %d\n",__FUNCTION__, index);
        }
        ret = wifi_hal_setRadioOperatingParameters(index, wifi_radio_oper_param);
        if (ret != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL,"%s: wifi radio parameter set failure: radio_index:%d\n",__FUNCTION__, index);
            return ret;
        } else {
            wifi_util_info_print(WIFI_CTRL,"%s: wifi radio parameter set success: radio_index:%d\n",__FUNCTION__, index);
        }

        startTime[index] = get_Uptime();
    }

    return RETURN_OK;
}

bool check_sta_ext_connection_status(void)
{
    unsigned int num_of_radios = getNumberRadios();
    unsigned int i = 0, j = 0;
    wifi_vap_info_map_t *vap_map = NULL;

    for (i = 0; i < num_of_radios; i++) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(i);
        if (vap_map == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:failed to get vap map for radio index: %d\n",__FUNCTION__, i);
            return -1;
        }

        for (j = 0; j < vap_map->num_vaps; j++) {
            if (isVapSTAMesh(vap_map->vap_array[j].vap_index)) {
                if (vap_map->vap_array[j].u.sta_info.conn_status == wifi_connection_status_connected) {
                    return true;
                }
            }
        }
    }

    return false;
}
wifi_platform_property_t *get_wifi_hal_cap_prop(void)
{
    wifi_mgr_t *wifi_mgr_obj = get_wifimgr_obj();
    return &wifi_mgr_obj->hal_cap.wifi_prop;
}

bool is_acs_channel_updated(unsigned int num_radios)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    for (unsigned int i = 0; i < num_radios; i++) {
        if (ctrl->acs_pending[i] == true) {
            return false;
        }
    }
    return true;
}

bool check_for_greylisted_mac_filter(void)
{
    acl_entry_t *acl_entry = NULL;
    rdk_wifi_vap_info_t *l_rdk_vap_array = NULL;
    unsigned int itr, itrj;
    bool greylist_rfc = false;
    int vap_index = 0;
    wifi_vap_info_map_t *wifi_vap_map = NULL;

    wifi_rfc_dml_parameters_t *rfc_info = (wifi_rfc_dml_parameters_t *)get_wifi_db_rfc_parameters();
    if (rfc_info) {
        greylist_rfc = rfc_info->radiusgreylist_rfc;
        if (greylist_rfc) {
            for (itr = 0; itr < getNumberRadios(); itr++) {
                wifi_vap_map = get_wifidb_vap_map(itr);
                for (itrj = 0; itrj < getMaxNumberVAPsPerRadio(itr); itrj++) {
                    vap_index = wifi_vap_map->vap_array[itrj].vap_index;
                    l_rdk_vap_array = get_wifidb_rdk_vap_info(vap_index);

                    if ((l_rdk_vap_array != NULL) && (l_rdk_vap_array->acl_map != NULL)) {
                        acl_entry = hash_map_get_first(l_rdk_vap_array->acl_map);
                        while(acl_entry != NULL) {
                            if (!is_zero_mac(acl_entry->mac) && (acl_entry->reason == WLAN_RADIUS_GREYLIST_REJECT)) {
                                return true;
                            }
                            acl_entry = hash_map_get_next(l_rdk_vap_array->acl_map, acl_entry);
                        }
                    }
                }
            }
        }
    }
    return false;
}

void bus_get_vap_init_parameter(const char *name, unsigned int *ret_val)
{
    if (name == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: name is NULL\n", __func__, __LINE__);
        return;
    }

    int rc = bus_error_success;
    unsigned int total_slept = 0;
    unsigned int max_retries = 5;
    char *pTmp = NULL;
    // rdk_dev_mode_type_t mode;
    wifi_global_param_t global_param = { 0 };
    wifi_ctrl_t *ctrl;
    raw_data_t data;

    memset(&data, 0, sizeof(raw_data_t));
    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    get_wifidb_obj()->desc.get_wifi_global_param_fn(&global_param);
    // set all default return values first
    if (strcmp(name, WIFI_DEVICE_MODE) == 0) {
        if (access(EASYMESH_OFF_FLAG, F_OK) == 0) {
             wifi_util_info_print(WIFI_CTRL, "%s:%d: detected %s, easy mesh is off\n",__func__, __LINE__, EASYMESH_OFF_FLAG);
#ifdef ONEWIFI_DEFAULT_NETWORKING_MODE
            *ret_val = ONEWIFI_DEFAULT_NETWORKING_MODE;
#else
            *ret_val = (unsigned int)global_param.device_network_mode;
#endif
        } else {
#if defined EASY_MESH_NODE
        int colocated_mode = ((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop.colocated_mode;
        /* Initially assign this to em_node mode to start with */
        *ret_val = (unsigned int)rdk_dev_mode_type_em_node;
        while (colocated_mode == -1) {
            /* sleep for 1 second and re-read the wifi_hal_getHalCapability till we get
               a valid colocated_mode */
            sleep(1);
            total_slept++;
            if (total_slept >= 30) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: Timeout waiting for valid colocated_mode, defaulting to em_node\n",
                        __func__, __LINE__);
                break;
            }
            wifi_hal_getHalCapability(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap);
            colocated_mode = ((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop.colocated_mode;
        }
        total_slept = 0;
        if (colocated_mode == 1) {
            *ret_val = (unsigned int)rdk_dev_mode_type_em_colocated_node;
        } else if (colocated_mode == 0) {
            *ret_val = (unsigned int)rdk_dev_mode_type_em_node;
        }
        wifi_util_info_print(WIFI_CTRL, "%s:%d: network_mode:%d.\n", __func__, __LINE__, *ret_val);
#else
       wifi_util_info_print(WIFI_CTRL,"%s:%d\n",__func__,__LINE__);
#ifdef ONEWIFI_DEFAULT_NETWORKING_MODE
        *ret_val = ONEWIFI_DEFAULT_NETWORKING_MODE;
#else
        *ret_val = (unsigned int)global_param.device_network_mode;
#endif
#endif
        } /* EASYMESH_OFF_FLAG not present */
        ctrl->network_mode = (unsigned int)*ret_val;

#ifdef ONEWIFI_DEFAULT_DEVICE_TYPE
        ctrl->dev_type = ONEWIFI_DEFAULT_DEVICE_TYPE;
#else
        ctrl->dev_type = dev_subtype_rdk;
#endif
    } else if (strcmp(name, WIFI_DEVICE_TUNNEL_STATUS) == 0) {
        *ret_val = DEVICE_TUNNEL_DOWN; // tunnel down
        max_retries = 0; // don't wait for tunnel status to be up at boot
    }

#if defined EASY_MESH_NODE
   if (ctrl->network_mode == rdk_dev_mode_type_em_node ) {
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d Don't need to proceed for DML fetch for RemoteAgent case, NetworkMode: %d\n",
                __func__, __LINE__, ctrl->network_mode);
            return;
   }
#endif

   while ((rc = get_bus_descriptor()->bus_data_get_fn(&ctrl->handle, name, &data)) !=
        bus_error_success) {
        if (total_slept >= max_retries) {
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus: Giving up on bus_data_get_fn for %s\n",
                __func__, __LINE__, name);
            get_bus_descriptor()->bus_data_free_fn(&data);
            return;
        }

        sleep(1);
        total_slept++;

        get_bus_descriptor()->bus_data_free_fn(&data);
        memset(&data, 0, sizeof(raw_data_t));
    }

    if (strcmp(name, WIFI_DEVICE_MODE) == 0) {
        if (data.data_type != bus_data_type_uint32) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d '%s' bus_data_get_fn failed with data_type:0x%x, rc:%d\n", __func__, __LINE__,
                name, data.data_type, rc);
            return;
        }

        *ret_val = data.raw_data.u32;
        ctrl->network_mode = (unsigned int)*ret_val;
        if (global_param.device_network_mode != (int)*ret_val) {
            global_param.device_network_mode = (int)*ret_val;
            update_wifi_global_config(&global_param);
        }
    } else if (strcmp(name, WIFI_DEVICE_TUNNEL_STATUS) == 0) {
        if (data.data_type != bus_data_type_string) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d '%s' bus_data_get_fn failed with data_type:0x%x, rc:%d\n", __func__, __LINE__,
                name, data.data_type, rc);
            return;
        }

        pTmp = (char *)data.raw_data.bytes;
        if (pTmp == NULL) {
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d: bus: Unable to get value in event:%s\n",
                __func__, __LINE__, name);
            return;
        }
        if (strcmp(pTmp, "Up") == 0) {
            *ret_val = 1;
        } else {
            *ret_val = 0;
        }

        get_bus_descriptor()->bus_data_free_fn(&data);
    }
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus_data_get_fn for %s: value:%d\n", __func__, __LINE__,
        name, *ret_val);
}

int bus_get_active_gw_parameter(const char *name, unsigned int *ret_val)
{
    wifi_ctrl_t *ctrl;
    raw_data_t data;
    bus_error_t status;

    memset(&data, 0, sizeof(raw_data_t));

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    status = get_bus_descriptor()->bus_data_get_fn(&ctrl->handle, name, &data);
    if (data.data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d '%s' bus_data_get_fn failed with data_type:%d, status:%d\n", __func__, __LINE__,
            name, data.data_type, status);
        return status;
    }

    *ret_val = (unsigned int)data.raw_data.b;
    wifi_util_info_print(WIFI_CTRL, "%s:%d bus_data_get_fn for %s: ret_val:%d\n", __func__,
        __LINE__, name, *ret_val);
    return RETURN_OK;
}

void start_extender_vaps(unsigned int radio_index)
{
    wifi_ctrl_t *ctrl;
    vap_svc_t *ext_svc;

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    ext_svc->start_fn(ext_svc, radio_index, NULL);
}

void start_gateway_vaps(unsigned int radio_index)
{
    vap_svc_t *priv_svc, *pub_svc, *mesh_gw_svc;
    unsigned int value;
    wifi_ctrl_t *ctrl;
    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    priv_svc = get_svc_by_type(ctrl, vap_svc_type_private);
    pub_svc = get_svc_by_type(ctrl, vap_svc_type_public);
    mesh_gw_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_gw);

    // start private
    priv_svc->start_fn(priv_svc, radio_index, NULL);

    // start mesh gateway if mesh is enabled
    value = get_wifi_mesh_vap_enable_status();
    if (value == true) {
        mesh_gw_svc->start_fn(mesh_gw_svc, radio_index, NULL);
    }

    value = false;
    // start public if tunnel is up
    bus_get_vap_init_parameter(WIFI_DEVICE_TUNNEL_STATUS, &value);
    if (value == true) {
        set_wifi_public_vap_enable_status();
        pub_svc->start_fn(pub_svc, radio_index, NULL);
    }

    value = false;
    if (bus_get_active_gw_parameter(WIFI_ACTIVE_GATEWAY_CHECK, &value) == RETURN_OK) {
        ctrl->active_gw_check = value;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to get the data for Active GW check\n", __func__, __LINE__);
    }
    
    if (is_sta_enabled() == true) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d start mesh sta\n",__func__, __LINE__);
        start_extender_vaps(radio_index);
    }
}

void stop_gateway_vaps(unsigned int radio_index)
{
    vap_svc_t *priv_svc, *pub_svc, *mesh_gw_svc;
    wifi_ctrl_t *ctrl;
    
    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    
    priv_svc = get_svc_by_type(ctrl, vap_svc_type_private);
    pub_svc = get_svc_by_type(ctrl, vap_svc_type_public);
    mesh_gw_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_gw);

    priv_svc->stop_fn(priv_svc, radio_index, NULL);
    pub_svc->stop_fn(pub_svc, radio_index, NULL);
    mesh_gw_svc->stop_fn(mesh_gw_svc, radio_index, NULL);
}

void stop_extender_vaps(unsigned int radio_index)
{
    wifi_ctrl_t *ctrl;
    vap_svc_t *ext_svc; 

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    ext_svc->stop_fn(ext_svc, radio_index, NULL);
}

int start_wifi_services(void)
{
    wifi_ctrl_t *ctrl = NULL;
    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();


    if (ctrl->network_mode == rdk_dev_mode_type_gw) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d start gw vaps\n",__func__, __LINE__);
        for (unsigned int radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
            start_radios(rdk_dev_mode_type_gw, radio_index);
            start_gateway_vaps(radio_index);
        }
        captive_portal_check();
#if !defined(NEWPLATFORM_PORT) && !defined(_SR213_PRODUCT_REQ_) && \
        (defined(_XB10_PRODUCT_REQ_) || defined(_SCER11BEL_PRODUCT_REQ_) || defined(_SCXF11BFL_PRODUCT_REQ_) || defined(_XER2_PRODUCT_REQ_))
        /* Function to check for default SSID and Passphrase for Private VAPS
        if they are default and last-reboot reason is SW get the previous config from Webconfig */
        validate_and_sync_private_vap_credentials();
#endif

    } else if (ctrl->network_mode == rdk_dev_mode_type_ext) {
        for (unsigned int radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
            start_radios(rdk_dev_mode_type_ext, radio_index);
            if (is_sta_enabled()) {
                wifi_util_info_print(WIFI_CTRL, "%s:%d start mesh sta\n", __func__, __LINE__);
                start_extender_vaps(radio_index);
            } else {
                wifi_util_info_print(WIFI_CTRL, "%s:%d mesh sta disabled\n", __func__, __LINE__);
            }
        }
    } else if (ctrl->network_mode == rdk_dev_mode_type_em_node) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d start em_mode\n",__func__, __LINE__);
        for (unsigned int radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
            start_radios(rdk_dev_mode_type_gw, radio_index);
            if (is_sta_enabled())
                start_extender_vaps(radio_index);
        }
    } else if (ctrl->network_mode == rdk_dev_mode_type_em_colocated_node) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d start em_colocated mode\n",__func__, __LINE__);
        for (unsigned int radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
            start_radios(rdk_dev_mode_type_gw, radio_index);
            start_gateway_vaps(radio_index);
        }
    }

    return RETURN_OK;
}

bool get_notify_wifi_from_psm(char *PsmParamName)
{
    int rc = 0;
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    raw_data_t data = { 0 };
    bool psm_notify_flag = false;
    char psm_notify_get[32] = "";

    wifi_util_dbg_print(WIFI_CTRL, "%s PSMParam %s \n", __func__, PsmParamName);

    data.data_type = bus_data_type_string;
    rc = get_bus_descriptor()->bus_method_invoke_fn(&g_wifi_mgr->ctrl.handle, PsmParamName,
        "GetPSMRecordValue()", NULL, &data, BUS_METHOD_GET);
    if (rc == bus_error_success) {
        strncpy(psm_notify_get, data.raw_data.bytes, (sizeof(psm_notify_get) - 1));
        wifi_util_dbg_print(WIFI_CTRL, " PSMDB value=%s\n", psm_notify_get);
        if (strcmp(psm_notify_get, "true") == 0) {
            psm_notify_flag = true;
        } else {
            psm_notify_flag = false;
        }
    }
    get_bus_descriptor()->bus_data_free_fn(&data);
    wifi_util_dbg_print(WIFI_CTRL, "get_notify_wifi_from_psm ends: %d\n", rc);

    return psm_notify_flag;
}

void set_notify_wifi_to_psm(char *PsmParamName, char *pInValue)
{
    bus_error_t rc;
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    raw_data_t data = { 0 };

    wifi_util_dbg_print(WIFI_CTRL, "Notify flag and values are different PSMParam %s pInValue %s\n",
        PsmParamName, pInValue);

    data.data_type = bus_data_type_string;
    data.raw_data.bytes = pInValue;
    data.raw_data_len = strlen(pInValue);
    rc = get_bus_descriptor()->bus_method_invoke_fn(&g_wifi_mgr->ctrl.handle, PsmParamName,
        "SetPSMRecordValue()", &data, NULL, BUS_METHOD_SET);

    wifi_util_dbg_print(WIFI_CTRL, "set_notify_wifi_to_psm ends: %d\n", rc);
}

int captive_portal_check(void)
{
#ifdef WIFI_CAPTIVE_PORTAL
    uint8_t num_of_radios = getNumberRadios();
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    UINT radio_index = 0;
    wifi_vap_info_map_t *wifi_vap_map = NULL;
    UINT i = 0;
    bus_error_t rc;
    bool default_private_credentials = false, get_config_wifi = false;
    bool portal_state;
    char default_ssid[128] = { 0 }, default_password[128] = { 0 };
    raw_data_t data;
    memset(&data, 0, sizeof(raw_data_t));

    bool psm_notify_flag = false;
    char inValue[32] = "";
    char *PsmParamName = "eRT.com.cisco.spvtg.ccsp.Device.WiFi.NotifyWiFiChanges";

    // Get CONFIG_WIFI
    rc = get_bus_descriptor()->bus_data_get_fn(&g_wifi_mgr->ctrl.handle, CONFIG_WIFI, &data);
    if (data.data_type != bus_data_type_boolean) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d '%s' bus_data_get_fn failed with data_type:%d, status:%d\n", __func__, __LINE__,
            CONFIG_WIFI, data.data_type, rc);
        return rc;
    }

    get_config_wifi = data.raw_data.b;
    wifi_util_info_print(WIFI_CTRL, "CONFIG_WIFI=%d is_factory_reset_done=%d fun %s \n",
        get_config_wifi, access(ONEWIFI_FR_FLAG, F_OK), __func__);

    // From previous release and captive portal is already customized then need not customize here
    if ((access(ONEWIFI_FR_FLAG, F_OK) != 0) && get_config_wifi == false) {
        wifi_util_info_print(WIFI_CTRL,
            "FactoryReset is not done and captive portal customization already done fun %s "
            "return\n",
            __func__);
        return RETURN_OK;
    }
    get_ssid_from_device_mac(default_ssid);

    for (radio_index = 0; radio_index < num_of_radios && !default_private_credentials;
         radio_index++) {

        wifi_vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(radio_index);
        for (i = 0; i < wifi_vap_map->num_vaps; i++) {

            if (strncmp(wifi_vap_map->vap_array[i].vap_name, "private_ssid",
                    strlen("private_ssid")) == 0) {

                wifi_hal_get_default_keypassphrase(default_password,
                    wifi_vap_map->vap_array[i].vap_index);

                if ((strcmp(wifi_vap_map->vap_array[i].u.bss_info.ssid, default_ssid) == 0) ||
                    ((strcmp(wifi_vap_map->vap_array[i].u.bss_info.security.u.key.key,
                          default_password) == 0))) {

                    wifi_util_dbg_print(WIFI_CTRL, "private vaps have default credentials\n");
                    default_private_credentials = true;
                    break;
                }
            }
        }
    }
    wifi_util_dbg_print(WIFI_CTRL, "Private vaps credentials= %d\n", default_private_credentials);

    // Get PSM value of eRT.com.cisco.spvtg.ccsp.Device.WiFi.NotifyWiFiChanges
    psm_notify_flag = get_notify_wifi_from_psm(PsmParamName);

    if (default_private_credentials != psm_notify_flag) {
        wifi_util_dbg_print(WIFI_CTRL, "PSM Notify flag and wifi values are different\n");
        if (default_private_credentials) {
            snprintf(inValue, sizeof(inValue), "%s", "true");
        } else {
            snprintf(inValue, sizeof(inValue), "%s", "false");
        }
        // set PSM value of eRT.com.cisco.spvtg.ccsp.Device.WiFi.NotifyWiFiChanges
        set_notify_wifi_to_psm(PsmParamName, inValue);
    }

    wifi_util_dbg_print(WIFI_CTRL, "CONFIG_WIFI= %d fun %s  and wifi_value %d \n", get_config_wifi,
        __func__, default_private_credentials);

    if (default_private_credentials != get_config_wifi) {
        wifi_util_dbg_print(WIFI_CTRL, "set CONFIG_WIFI value to %d\n",
            default_private_credentials);
        if (default_private_credentials) {
            portal_state = true;
        } else {
            portal_state = false;
        }

        memset(&data, 0, sizeof(raw_data_t));
        data.data_type = bus_data_type_boolean;
        data.raw_data.b = portal_state;

        rc = get_bus_descriptor()->bus_set_fn(&g_wifi_mgr->ctrl.handle, CONFIG_WIFI, &data);
        if (rc != bus_error_success) {
            wifi_util_error_print(WIFI_CTRL,
                "bus: bus_set_fn error Device.DeviceInfo.X_RDKCENTRAL-COM_ConfigureWiFi\n");
        }
    }
    wifi_util_info_print(WIFI_CTRL, " Captive_portal Ends after NotifyWifiChanges\n");
#else // WIFI_CAPTIVE_PORTAL
    // Some devices use captive portal only for SelfHelp, and the UI need not be redirected to
    // captive portal.
    bus_error_t rc;
    bool portal_state = false;
    raw_data_t data;
    memset(&data, 0, sizeof(raw_data_t));

    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();

    data.data_type = bus_data_type_boolean;
    data.raw_data.b = portal_state;

    rc = get_bus_descriptor()->bus_set_fn(&g_wifi_mgr->ctrl.handle, CONFIG_WIFI, &data);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL,
            "bus: bus_set_fn error Device.DeviceInfo.X_RDKCENTRAL-COM_ConfigureWiFi\n");
    }

#endif // WIFI_CAPTIVE_PORTAL
    return RETURN_OK;
}

int start_wifi_health_monitor_thread(void)
{
    static BOOL monitor_running = false;

    if (monitor_running == true) {
        wifi_util_error_print(WIFI_CTRL, "-- %s %d start_wifi_health_monitor_thread already running\n", __func__, __LINE__);
        return RETURN_OK;
    }

    if ((start_wifi_monitor() < RETURN_OK)) {
        wifi_util_error_print(WIFI_CTRL, "-- %s %d start_wifi_health_monitor_thread fail\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    monitor_running = true;

    return RETURN_OK;
}

int scan_results_callback(int radio_index, wifi_bss_info_t **bss, unsigned int *num)
{
    scan_results_t  *res;

    if (*num) {
        // if number of scanned AP's is more than size of res.bss array - truncate
        if (*num > MAX_SCANNED_VAPS){
            *num = MAX_SCANNED_VAPS;
        }
    }

    res = (scan_results_t *)calloc(1, sizeof(scan_results_t));
    if(!res) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d Failed to allocate memory for scan_results_t\n", __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    res->radio_index = radio_index;
    res->num = *num;
    if (*num > 0 && *bss != NULL) {
        memcpy((unsigned char *)res->bss, (unsigned char *)(*bss), (*num)*sizeof(wifi_bss_info_t));
    }

    if (is_sta_enabled()) {
        if(push_event_to_ctrl_queue(res, sizeof(scan_results_t), wifi_event_type_hal_ind,
            wifi_event_scan_results, NULL) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d Failed to push scan_results to queue\n", __FUNCTION__, __LINE__);
            free(*bss);
            free(res);
            return RETURN_ERR;
        }
    }
    free(*bss);
    free(res);

    return RETURN_OK;
}

void sta_connection_handler(const char *vif_name, wifi_bss_info_t *bss_info, wifi_station_stats_t *sta)
{
    rdk_sta_data_t sta_data = {0};
    if (!vif_name) {
        wifi_util_dbg_print(WIFI_CTRL,"%s: vif_name is Invalid\n",__FUNCTION__);
        return;
    }

    memcpy(&sta_data.stats, sta, sizeof(wifi_station_stats_t));
    memcpy(&sta_data.bss_info, bss_info, sizeof(wifi_bss_info_t));
    snprintf(sta_data.interface_name, sizeof(wifi_interface_name_t), "%s", vif_name);

    push_event_to_ctrl_queue((rdk_sta_data_t *)&sta_data, sizeof(rdk_sta_data_t), wifi_event_type_hal_ind, wifi_event_hal_sta_conn_status, NULL);
    wifi_util_dbg_print(WIFI_CTRL,"%s: STA data is pushed to the ctrl queue: sta_data.interface_name=%s\n",__FUNCTION__, sta_data.interface_name);
}

int sta_connection_status(int apIndex, wifi_bss_info_t *bss_dev, wifi_station_stats_t *sta)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    wifi_interface_name_t *vif_name = get_interface_name_for_vap_index(apIndex, &g_wifi_mgr->hal_cap.wifi_prop);

    wifi_util_dbg_print(WIFI_CTRL,"%s:%d: backhaul connection status changed\n", __func__, __LINE__);
    sta_connection_handler((char *)vif_name, bss_dev, sta);
    return RETURN_OK;
}

#ifdef WIFI_HAL_VERSION_3_PHASE2
int mgmt_wifi_frame_recv(int ap_index, wifi_frame_t *frame)
{
    frame_data_t wifi_mgmt_frame;

    memset(&wifi_mgmt_frame, 0, sizeof(wifi_mgmt_frame));
    if (frame == NULL) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d Invalid frame pointer\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if ((frame->len > 0) && (!frame->data)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d Invalid frame data pointer for len: %d\n", __func__, __LINE__, frame->len);
        return RETURN_ERR;
    }

    wifi_mgmt_frame.frame.ap_index = ap_index;
    memcpy(wifi_mgmt_frame.frame.sta_mac, frame->sta_mac, sizeof(mac_address_t));
    wifi_mgmt_frame.frame.type = frame->type;
    wifi_mgmt_frame.frame.dir = frame->dir; 
    wifi_mgmt_frame.frame.sig_dbm = frame->sig_dbm;
    wifi_mgmt_frame.frame.phy_rate = frame->phy_rate;
    wifi_mgmt_frame.frame.token = frame->token;
    wifi_mgmt_frame.frame.recv_freq = frame->recv_freq;
    if (frame->len > MAX_FRAME_SZ) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d Received frame len: %d, more than allowed allocation\n", __func__, __LINE__, frame->len);
        return RETURN_ERR;
    }
    wifi_mgmt_frame.frame.len = frame->len;
    memcpy(wifi_mgmt_frame.data, frame->data, frame->len);

    //In side this API we have allocate memory and send it to control queue
    push_event_to_ctrl_queue(&wifi_mgmt_frame, sizeof(wifi_mgmt_frame), wifi_event_type_hal_ind, wifi_event_hal_mgmt_frames, NULL);

    return RETURN_OK;
}
#else
#if defined(_XB7_PRODUCT_REQ_) || defined(_CBR_PRODUCT_REQ_) || defined(_SCXF11BFL_PRODUCT_REQ_)
int mgmt_wifi_frame_recv(int ap_index, mac_address_t sta_mac, uint8_t *frame, uint32_t len, wifi_mgmtFrameType_t type, wifi_direction_t dir, int sig_dbm , int phy_rate, unsigned int recv_freq)
#else
int mgmt_wifi_frame_recv(int ap_index, mac_address_t sta_mac, uint8_t *frame, uint32_t len, wifi_mgmtFrameType_t type, wifi_direction_t dir, unsigned int recv_freq)
#endif
{
    wifi_actionFrameHdr_t *paction = NULL;
    frame_data_t mgmt_frame;
    wifi_event_subtype_t evt_subtype = wifi_event_hal_unknown_frame;
    wifi_monitor_data_t *data = NULL;

    if (len == 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d Recived zero length frame\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (len > MAX_FRAME_SZ) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d Recived frame len: %d, more than allowed allocation\n", __func__, __LINE__, len);
        return RETURN_ERR;
    }

    memset(&mgmt_frame, 0, sizeof(mgmt_frame));
    mgmt_frame.frame.ap_index = ap_index;
    memcpy(mgmt_frame.frame.sta_mac, sta_mac, sizeof(mac_address_t));
    mgmt_frame.frame.type = type;
    mgmt_frame.frame.dir = dir;
#if defined(_XB7_PRODUCT_REQ_) || defined(_CBR_PRODUCT_REQ_) || defined(_SCXF11BFL_PRODUCT_REQ_)
    mgmt_frame.frame.sig_dbm = sig_dbm;
    mgmt_frame.frame.phy_rate = phy_rate;
#endif

    if (type == WIFI_MGMT_FRAME_TYPE_PROBE_REQ) {
        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;
        evt_subtype = wifi_event_hal_probe_req_frame;
    } else if (type == WIFI_MGMT_FRAME_TYPE_AUTH) {
        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;
        evt_subtype = wifi_event_hal_auth_frame;
    } else if (type == WIFI_MGMT_FRAME_TYPE_ASSOC_REQ) {
        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;
        evt_subtype = wifi_event_hal_assoc_req_frame;
        set_assoc_req_frame_data(&mgmt_frame);
    } else if (type == WIFI_MGMT_FRAME_TYPE_ASSOC_RSP) {
        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;
        evt_subtype = wifi_event_hal_assoc_rsp_frame;
    } else if (type == WIFI_MGMT_FRAME_TYPE_REASSOC_REQ) {
        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;
        evt_subtype = wifi_event_hal_reassoc_req_frame;
        set_assoc_req_frame_data(&mgmt_frame);
    } else if (type == WIFI_MGMT_FRAME_TYPE_REASSOC_RSP) {
        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;
        evt_subtype = wifi_event_hal_reassoc_rsp_frame;
    } else if (type == WIFI_MGMT_FRAME_TYPE_ACTION) {
        // Validate minimum ACTION frame length before proceeding
        if (len < sizeof(struct ieee80211_frame) + 1) {
            wifi_util_dbg_print(WIFI_CTRL,"%s:%d: Dropping short ACTION frame (len=%u)\n", __func__, __LINE__, len);
            return RETURN_ERR;
        }

        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;

        data = (wifi_monitor_data_t *)malloc(sizeof(wifi_monitor_data_t));
        if (data == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d: Failed to allocate memory\n", __func__, __LINE__);
            return RETURN_ERR;
        }
        memset(data, 0, sizeof(wifi_monitor_data_t));

        data->ap_index = ap_index;
        data->u.msg.frame.ap_index = ap_index;
        memcpy(data->u.msg.frame.sta_mac, sta_mac, sizeof(mac_address_t));
        data->u.msg.frame.type = type;
        data->u.msg.frame.dir = dir;
#if defined(_XB7_PRODUCT_REQ_) || defined(_CBR_PRODUCT_REQ_) || defined(_SCXF11BFL_PRODUCT_REQ_)
    mgmt_frame.frame.sig_dbm = sig_dbm;
    mgmt_frame.frame.phy_rate = phy_rate;
#endif
        data->u.msg.frame.len = len;
        data->u.msg.frame.recv_freq = recv_freq;

        memcpy(&data->u.msg.data, frame, len);

        paction = (wifi_actionFrameHdr_t *)(frame + sizeof(struct ieee80211_frame));
        if (paction->cat == wifi_action_frame_wnm) {
            evt_subtype = wifi_event_hal_wnm_action_frame;
        } else {
            evt_subtype = wifi_event_hal_dpp_public_action_frame;
        }

        push_event_to_monitor_queue(data, wifi_event_monitor_action_frame, NULL);
        free(data);
        data = NULL;

        switch (paction->cat) {
            case wifi_action_frame_type_public:
                get_action_frame_evt_params(frame, len, &mgmt_frame, &evt_subtype);
                break;
            case wifi_action_frame_type_radio_msmt:
                evt_subtype = wifi_event_br_report;
                break;
            default:
                break;
        }
    } else if (type == WIFI_MGMT_FRAME_TYPE_BEACON) {
        memcpy(mgmt_frame.data, frame, len);
        mgmt_frame.frame.len = len;
        evt_subtype = wifi_event_hal_csa_beacon_frame;
    }
    if (evt_subtype != wifi_event_hal_unknown_frame) {
        push_event_to_ctrl_queue((frame_data_t *)&mgmt_frame, sizeof(mgmt_frame), wifi_event_type_hal_ind, evt_subtype, NULL);
    } else {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d: Unknown frame type received! skipped push_event_to_ctrl_queue, ap_index:%d, type:%d\n", __func__, __LINE__, ap_index, type);
    }
    return RETURN_OK;
}
#endif


void get_gas_init_frame_evt_params(uint8_t *frame, uint32_t len, frame_data_t *mgmt_frame, wifi_event_subtype_t *evt_subtype)
{
    unsigned short query_len, *pquery_len;
    unsigned char *query_req;
    unsigned char *frame_end = frame + len;
    wifi_advertisementProtoElement_t *adv_proto_elem;
    wifi_advertisementProtoTuple_t *adv_tuple;
    const char dpp_oui[3] = {0x50, 0x6f, 0x9a};
    wifi_gasInitialRequestFrame_t *pgas_req = (wifi_gasInitialRequestFrame_t *)frame;

    adv_proto_elem = &pgas_req->proto_elem;
    adv_tuple = &adv_proto_elem->proto_tuple;

    wifi_util_dbg_print(WIFI_CTRL,"%s:%d: advertisement proto element id:%d length:%d\n", __func__, __LINE__, adv_proto_elem->id, adv_proto_elem->len);

    unsigned char *proto_tuple_ptr;
    size_t remaining_len;

    proto_tuple_ptr = (unsigned char *)&adv_proto_elem->proto_tuple;

    if (proto_tuple_ptr > frame_end) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Invalid GAS initial request frame\n", __func__, __LINE__);
        return;
    }

    remaining_len = frame_end - proto_tuple_ptr;

    if (remaining_len < adv_proto_elem->len + sizeof(query_len)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Invalid GAS initial request frame, query_len field out of bounds\n", __func__, __LINE__);
        return;
    }

    pquery_len = (unsigned short *)(proto_tuple_ptr + adv_proto_elem->len);

    memcpy(&query_len, pquery_len, sizeof(query_len));

    if ((size_t)query_len > MAX_FRAME_SZ) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Invalid GAS initial request frame, query length exceeds max frame size\n", __func__, __LINE__);
        return;
    }

    query_req = (unsigned char *)pquery_len + sizeof(query_len);

    if ((size_t)(frame_end - query_req) < (size_t)query_len) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Invalid GAS initial request frame, query length exceeds frame length\n", __func__, __LINE__);
        return;
    }

    switch (adv_tuple->adv_proto_id) {

        case wifi_adv_proto_id_vendor_specific:
            if ((adv_tuple->len == sizeof(dpp_oui) + 2) && (memcmp(adv_tuple->oui, dpp_oui, sizeof(dpp_oui)) == 0) &&
                    (*(adv_tuple->oui + sizeof(dpp_oui)) == DPP_OUI_TYPE) && (*(adv_tuple->oui + sizeof(dpp_oui) + 1) == DPP_CONFPROTO)) {
                wifi_util_dbg_print(WIFI_CTRL,"%s:%d dpp gas initial req frame received callback, length:%d\n", __func__, __LINE__, query_len);
                *evt_subtype = wifi_event_hal_dpp_config_req_frame;
                memcpy(mgmt_frame->data, query_req, query_len);
                mgmt_frame->frame.len = query_len;
                mgmt_frame->frame.token = pgas_req->token;

            }
            break;

        case wifi_adv_proto_id_anqp:
            wifi_util_dbg_print(WIFI_CTRL,"%s:%d anqp gas initial req frame received call back, length:%d\n", __func__, __LINE__, query_len);
            *evt_subtype = wifi_event_hal_anqp_gas_init_frame;
            memcpy(mgmt_frame->data, query_req, query_len);
            mgmt_frame->frame.len = query_len;
            mgmt_frame->frame.token = pgas_req->token;
            break;

        default:
            break;
    }
}

void get_action_frame_evt_params(uint8_t *frame, uint32_t len, frame_data_t *mgmt_frame, wifi_event_subtype_t *evt_subtype)
{
    unsigned char *public_action_data;
    wifi_publicActionFrameHdr_t *ppublic_hdr = (wifi_publicActionFrameHdr_t *)(frame + sizeof(struct ieee80211_frame)); // frame_control + duration + da + sa + bssid + seq

    len -= sizeof(struct ieee80211_frame);

    public_action_data = (unsigned char *)ppublic_hdr + sizeof(wifi_publicActionFrameHdr_t);
    len -= sizeof(wifi_publicActionFrameHdr_t);

    switch (ppublic_hdr->action) {

        case wifi_public_action_type_vendor:
            break;

        case wifi_public_action_type_gas_init_req:
            get_gas_init_frame_evt_params(public_action_data, len, mgmt_frame, evt_subtype);
            break;

        case wifi_public_action_type_gas_comeback_req:
            break;

        default:
            break;
    }

}

void channel_change_callback(wifi_channel_change_event_t radio_channel_param)
{
    wifi_channel_change_event_t channel_change;
    memset(&channel_change, 0, sizeof(channel_change));

    memcpy(&channel_change, &radio_channel_param, sizeof(wifi_channel_change_event_t));

    push_event_to_ctrl_queue((wifi_channel_change_event_t *)&channel_change, sizeof(wifi_channel_change_event_t), wifi_event_type_hal_ind, wifi_event_hal_channel_change, NULL);
    return;
}

static int wps_event_callback(int apIndex, wifi_wps_ev_t event)
{
    wifi_wps_event_t wps_event = {};

    wps_event.vap_index = apIndex;
    wps_event.event = event;

    push_event_to_ctrl_queue((wifi_wps_event_t *)&wps_event, sizeof(wifi_wps_event_t),
        wifi_event_type_hal_ind, wifi_event_hal_wps_results, NULL);

    return RETURN_OK;
}

int init_wifi_ctrl(wifi_ctrl_t *ctrl)
{
    unsigned int i;
    pthread_condattr_t cond_attr;

    remove_wifi_init_data_ready_file();
    ctrl->db_consolidated = (0 == access("/tmp/db_consolidated", F_OK));

    //Initialize Webconfig Framework
    ctrl->webconfig.initializer = webconfig_initializer_onewifi;
    ctrl->webconfig.apply_data = (webconfig_apply_data_t) webconfig_ctrl_apply;

    if (webconfig_init(&ctrl->webconfig) != webconfig_error_none) {
        wifi_util_error_print(WIFI_MGR, "[%s]:%d Init WiFi Web Config  fail\n",__FUNCTION__,__LINE__);
        // unregister and deinit everything
        return RETURN_ERR;
    }
    
    clock_gettime(CLOCK_MONOTONIC, &ctrl->last_polled_time);
    pthread_condattr_init(&cond_attr);
    pthread_condattr_setclock(&cond_attr, CLOCK_MONOTONIC);
    pthread_cond_init(&ctrl->cond, &cond_attr);
    pthread_condattr_destroy(&cond_attr);
    pthread_mutexattr_init(&ctrl->attr);
    pthread_mutexattr_settype(&ctrl->attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&ctrl->queue_lock, &ctrl->attr);
    pthread_mutex_init(&ctrl->events_bus_data.events_bus_lock, NULL);

    ctrl->poll_period = QUEUE_WIFI_CTRL_TASK_TIMEOUT;

    /*Intialize the scheduler*/
    ctrl->sched = scheduler_init();
    if (ctrl->sched == NULL) {
        deinit_wifi_ctrl(ctrl);
        wifi_util_error_print(WIFI_CTRL, "RDK_LOG_WARN, WIFI %s: control monitor scheduler init failed\n", __FUNCTION__);
        return RETURN_ERR;
    }

    ctrl->queue = queue_create();
    if (ctrl->queue == NULL) {
        deinit_wifi_ctrl(ctrl);
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_WARN, WIFI %s: control monitor queue create failed\n",__FUNCTION__);
        return RETURN_ERR;
    }

    ctrl->vif_apply_pending_queue = queue_create();
    if (ctrl->vif_apply_pending_queue == NULL) {
        deinit_wifi_ctrl(ctrl);
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_WARN, WIFI %s: vif apply pending queue create failed\n",__FUNCTION__);
        return RETURN_ERR;
    }

    ctrl->events_bus_data.events_bus_queue = queue_create();
    if (ctrl->events_bus_data.events_bus_queue == NULL) {
        deinit_wifi_ctrl(ctrl);
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_WARN, WIFI %s: bus data events queue create failed\n",__FUNCTION__);
        return RETURN_ERR;
    }

    // initialize the vap service objects
    for (i = 0; i < vap_svc_type_max; i++) {
        svc_init(&ctrl->ctrl_svc[i], (vap_svc_type_t)i);
    }

    //Register to BUS for webconfig interactions
    bus_register_handlers(ctrl);

    ctrl->bus_events_subscribed = false;
    ctrl->device_tunnel_status_subscribed = false;
    ctrl->hotspot_status_subscribed = false;
    ctrl->hotspot_enabled = false;
    ctrl->tunnel_events_subscribed = false;

    // subscribe for BUS events
    bus_subscribe_events(ctrl);

    //Register wifi hal sta connect/disconnect callback
    wifi_hal_staConnectionStatus_callback_register(sta_connection_status);

    //Register wifi hal scan results callback
    wifi_hal_scanResults_callback_register(scan_results_callback);

    //Register wifi hal frame recv callback
    wifi_hal_mgmt_frame_callbacks_register(mgmt_wifi_frame_recv);

    /* Register wifi hal channel change events callback */
    wifi_chan_event_register(channel_change_callback);

    wifi_wpsEvent_callback_register(wps_event_callback);

#if defined(FEATURE_SUPPORT_WEBCONFIG)
    register_with_webconfig_framework();
#endif

    return RETURN_OK;
}

#if HAL_IPC
int onewifi_get_ap_assoc_dev_diag_res3(int ap_index, 
                                       wifi_associated_dev3_t *assoc_dev_array, 
                                       unsigned int *output_array_size)
{
    return get_sta_stats_for_vap(ap_index, assoc_dev_array, output_array_size);
}

int onewifi_get_neighbor_ap2(int radio_index, 
                             wifi_neighbor_ap2_t *neighbor_results,
                             unsigned int *output_array_size)
{
    get_neighbor_scan_cfg(radio_index, neighbor_results, output_array_size);

    return 0;
}

int onewifi_get_radio_channel_stats(int radio_index, 
                                    wifi_channelStats_t *channel_stats_array, 
                                    int *array_size)
{
    return get_radio_channel_stats(radio_index, channel_stats_array, array_size);
}

int onewifi_get_radio_traffic_stats(int radio_index, 
                                    wifi_radioTrafficStats2_t *radio_traffic_stats)
{
    get_radio_data(radio_index, radio_traffic_stats);

    return 0;
}

typedef int (* app_get_ap_assoc_dev_diag_res3_t)(int ap_index, 
                                                 wifi_associated_dev3_t *assoc_dev_array, 
                                                 unsigned int *output_array_size);

typedef int (* app_get_neighbor_ap2_t) (int radio_index, 
                                        wifi_neighbor_ap2_t *neighbor_results,
                                        unsigned int *output_array_size);

typedef int (* app_get_radio_channel_stats_t) (int radio_index, 
                                               wifi_channelStats_t *channel_stats_array, 
                                               int *array_size);

typedef int (* app_get_radio_traffic_stats_t) (int radio_index, 
                                               wifi_radioTrafficStats2_t *radio_traffic_stats);

typedef struct {
    unsigned int version;
    app_get_ap_assoc_dev_diag_res3_t app_get_ap_assoc_dev_diag_res3_fn;     
    app_get_neighbor_ap2_t           app_get_neighbor_ap2_fn;
    app_get_radio_channel_stats_t    app_get_radio_channel_stats_fn;
    app_get_radio_traffic_stats_t    app_get_radio_traffic_stats_fn;
} wifi_app_info_t;

typedef struct{
    wifi_vap_info_map_t *vap_map;
    wifi_app_info_t *app_info;
} wifi_hal_post_init_t;

int wifi_hal_platform_post_init()
{
    int ret = RETURN_OK;
    unsigned int num_of_radios = getNumberRadios();
    unsigned int index = 0;
    wifi_vap_info_map_t *vap_map = NULL;
    wifi_vap_info_map_t *p_vap_map = NULL;
    wifi_hal_post_init_t post_init_struct;

    vap_map = (wifi_vap_info_map_t *)malloc(sizeof(wifi_vap_info_map_t) * MAX_NUM_RADIOS);
    if (vap_map == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Failed to allocate memory for vap_map\n",__func__, __LINE__);
        return RETURN_ERR;
    }

    memset(vap_map, 0, sizeof(wifi_vap_info_map_t) * MAX_NUM_RADIOS);

    for (index = 0; index < num_of_radios; index++) {
        p_vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(index);
        if (p_vap_map != NULL) {
            memcpy(&vap_map[index], p_vap_map, sizeof(wifi_vap_info_map_t));
        } else {
            wifi_util_error_print(WIFI_CTRL,"%s:%d vap_map NULL for radio_index:%d\r\n",__func__, __LINE__, index);
        }
    }

    wifi_util_info_print(WIFI_CTRL,"%s: start wifi apps\n",__FUNCTION__);

    post_init_struct.vap_map = vap_map;
    post_init_struct.app_info = (wifi_app_info_t*) malloc(sizeof(wifi_app_info_t));

    if (!post_init_struct.app_info){
        wifi_util_error_print(WIFI_CTRL,"%s failed to allocate memory for wifi_app_info_t\n",__FUNCTION__);
        free(vap_map);
        vap_map = NULL;
        return RETURN_ERR;
    }
    post_init_struct.app_info->app_get_ap_assoc_dev_diag_res3_fn = onewifi_get_ap_assoc_dev_diag_res3;
    post_init_struct.app_info->app_get_neighbor_ap2_fn = onewifi_get_neighbor_ap2;
    post_init_struct.app_info->app_get_radio_channel_stats_fn = onewifi_get_radio_channel_stats;
    post_init_struct.app_info->app_get_radio_traffic_stats_fn = onewifi_get_radio_traffic_stats;

    ret = wifi_hal_post_init(&post_init_struct);
  
    free(post_init_struct.app_info);
    free(vap_map);
    vap_map = NULL;
    
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL,"%s start wifi apps failed, ret:%d\n",__FUNCTION__, ret);
        return RETURN_ERR;
    }

    return RETURN_OK;
}
#else
int wifi_hal_platform_post_init()
{
    int ret = RETURN_OK;
    unsigned int num_of_radios = getNumberRadios();
    unsigned int index = 0;
    wifi_vap_info_map_t *vap_map = NULL;
    wifi_vap_info_map_t *p_vap_map = NULL;
    wifi_global_param_t *global_param;

    vap_map = (wifi_vap_info_map_t *)malloc(sizeof(wifi_vap_info_map_t) * MAX_NUM_RADIOS);
    if (vap_map == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Failed to allocate memory for vap_map\n",__func__, __LINE__);
        return RETURN_ERR;
    }

    memset(vap_map, 0, sizeof(wifi_vap_info_map_t) * MAX_NUM_RADIOS);

    for (index = 0; index < num_of_radios; index++) {
        p_vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(index);
        if (p_vap_map != NULL) {
            memcpy(&vap_map[index], p_vap_map, sizeof(wifi_vap_info_map_t));
        } else {
            wifi_util_error_print(WIFI_CTRL,"%s:%d vap_map NULL for radio_index:%d\r\n",__func__, __LINE__, index);
        }
    }

    wifi_util_info_print(WIFI_CTRL,"%s: start wifi apps\n",__FUNCTION__);

    ret = wifi_hal_post_init(vap_map);
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL,"%s start wifi apps failed, ret:%d\n",__FUNCTION__, ret);
        free(vap_map);
        vap_map = NULL;
        return RETURN_ERR;
    }

    global_param = get_wifidb_wifi_global_param();
    if (global_param != NULL) {
        wifi_hal_set_mgt_frame_rate_limit(global_param->mgt_frame_rate_limit_enable,
            global_param->mgt_frame_rate_limit, global_param->mgt_frame_rate_limit_window_size,
            global_param->mgt_frame_rate_limit_cooldown_time);
    }

    free(vap_map);
    vap_map = NULL;
    return RETURN_OK;
}
#endif // HAL_IPC

void telemetry_bootup_time_wifibroadcast()
{
    wifi_vap_info_t *vapInfo = NULL;
    BOOL advertise_enabled = FALSE;
    UINT apIndex = 0;
    int num_radios = getNumberRadios();
    for (int i = 0; i < num_radios; i++) {
        apIndex = getPrivateApFromRadioIndex(i);
        wifi_util_dbg_print(WIFI_CTRL, "bootup_time_wifibroadcast - apIndex %d\n",apIndex);
        vapInfo =  get_wifidb_vap_parameters(apIndex);
        if(vapInfo != NULL) {
            if ( vapInfo->u.bss_info.showSsid == TRUE) {
                advertise_enabled = TRUE;
            }
        }
        if(advertise_enabled) {
            advertise_enabled = FALSE;
            unsigned int uptime;
            uptime = get_Uptime();
            wifi_util_info_print(WIFI_CTRL, "Wifi_Broadcast_complete:%d\n",uptime);
            get_stubs_descriptor()->t2_event_d_fn("bootuptime_WifiBroadcasted_split", uptime);
            wifi_util_info_print(WIFI_CTRL,"Wifi_Name_Broadcasted:%s\n",vapInfo->u.bss_info.ssid);
        }
    }
}

void check_log_upload_cron_job()
{
    if (access("/nvram/wifi_log_upload",F_OK) == 0) {
        wifi_util_dbg_print(WIFI_CTRL,"Device.WiFi.Log_Uploadd cronjob was added\n");
        get_stubs_descriptor()->v_secure_system_fn("/usr/ccsp/wifi/wifi_logupload.sh start");
    }
}

int init_wireless_interface_mac()
{
    unsigned int itr=0;
    unsigned int j = 0;
    unsigned int k = 0;
    int ret = RETURN_OK;
    wifi_vap_info_map_t  *hal_vap_info_map = NULL;
    wifi_vap_info_t *wifi_vap_info = NULL;
    wifi_vap_info_map_t *mgr_vap_info_map = NULL;

    hal_vap_info_map = (wifi_vap_info_map_t *)malloc(sizeof(wifi_vap_info_map_t));
    if (hal_vap_info_map == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Failed to allocate memory for hal_vap_info_map\n",__FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    for (itr=0; itr < getNumberRadios(); itr++) {
        memset(hal_vap_info_map, 0, sizeof(wifi_vap_info_map_t));

        //wifi_hal_getRadioVapInfoMap is used  to get the macaddress of wireless interfaces
        ret = wifi_hal_getRadioVapInfoMap(itr, hal_vap_info_map);
        if (ret != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s wifi_hal_getRadioVapInfoMap returned with error %d for radio : %d\n",
                    __FUNCTION__, ret, itr);
            free(hal_vap_info_map);
            hal_vap_info_map = NULL;
            return RETURN_ERR;
        }

        //get the mgr map_info_map
        mgr_vap_info_map = get_wifidb_vap_map(itr);
        if (mgr_vap_info_map == NULL) {
            wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s get_wifidb_vap_map returned with error %d for radio : %d\n",
                    __FUNCTION__, ret, itr);
            free(hal_vap_info_map);
            hal_vap_info_map = NULL;
            return RETURN_ERR;
        }

        for (j = 0; j < hal_vap_info_map->num_vaps; j++) {
            for (k = 0; k < mgr_vap_info_map->num_vaps; k++) {

                //compare the vap_names from hal_vap_info_map and mgr_vap_info_map to get the wifi_vap_info structure
                if (strncmp(hal_vap_info_map->vap_array[j].vap_name, mgr_vap_info_map->vap_array[k].vap_name, strlen(hal_vap_info_map->vap_array[j].vap_name)) == 0) {
                    wifi_vap_info = &mgr_vap_info_map->vap_array[k];
                    break;
                }
            }

            if (wifi_vap_info == NULL) {
                free(hal_vap_info_map);
                hal_vap_info_map = NULL;
                return RETURN_ERR;
            }

            //For backhaul interfaces, update the sta_info.mac
            if (strncmp((char *)hal_vap_info_map->vap_array[j].vap_name, "mesh_sta", strlen("mesh_sta")) == 0) {
                memcpy(wifi_vap_info->u.sta_info.mac, hal_vap_info_map->vap_array[j].u.sta_info.mac, sizeof(wifi_vap_info->u.sta_info.mac));
                wifi_util_dbg_print(WIFI_CTRL,"%s:%d: vapindex %d vap_name : %s Mac address : %02X:%02X:%02X:%02X:%02X:%02X\n",__func__, __LINE__,
                        wifi_vap_info->vap_index,
                        wifi_vap_info->vap_name,
                        wifi_vap_info->u.sta_info.mac[0],
                        wifi_vap_info->u.sta_info.mac[1],
                        wifi_vap_info->u.sta_info.mac[2],
                        wifi_vap_info->u.sta_info.mac[3],
                        wifi_vap_info->u.sta_info.mac[4],
                        wifi_vap_info->u.sta_info.mac[5]
                        );
            } else {
                //For fronthaul interfaces, update the bss_info.bssid
                memcpy(wifi_vap_info->u.bss_info.bssid, hal_vap_info_map->vap_array[j].u.bss_info.bssid, sizeof(wifi_vap_info->u.bss_info.bssid));
                wifi_util_dbg_print(WIFI_CTRL,"%s:%d: vapindex %d vap_name : %s Mac address : %02X:%02X:%02X:%02X:%02X:%02X\n",__func__, __LINE__,
                        wifi_vap_info->vap_index,
                        wifi_vap_info->vap_name,
                        wifi_vap_info->u.bss_info.bssid[0],
                        wifi_vap_info->u.bss_info.bssid[1],
                        wifi_vap_info->u.bss_info.bssid[2],
                        wifi_vap_info->u.bss_info.bssid[3],
                        wifi_vap_info->u.bss_info.bssid[4],
                        wifi_vap_info->u.bss_info.bssid[5]
                        );
            }
        }
    }
    free(hal_vap_info_map);
    hal_vap_info_map = NULL;
    return RETURN_OK;
}

#if defined(CONFIG_IEEE80211BE)
/**
 * Called after init_wireless_interface_mac() so mgr cache BSSIDs are populated.
 * Updates mld_enable/mld_addr in the mgr cache and writes changed radios to DB.
 */
void init_wifi_mld_groups(void)
{
    unsigned int r_idx = 0;
    unsigned int k = 0;
    wifi_vap_info_map_t *mgr_vap_map = NULL;
    bool original_mld_enable[MAX_VAP] = { false };
    unsigned int original_link_id[MAX_VAP] = { 0 };
    wifi_encryption_method_t original_encr[MAX_VAP] = { 0 };

    for (r_idx = 0; r_idx < getNumberRadios(); r_idx++) {
        mgr_vap_map = get_wifidb_vap_map(r_idx);
        if (mgr_vap_map == NULL) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d: Failed to get mgr_vap_map for radio index %d\n", __func__, __LINE__, r_idx);
            continue;
        }

        for (k = 0; k < mgr_vap_map->num_vaps; k++) {
            wifi_vap_info_t *vap = &mgr_vap_map->vap_array[k];
            if (vap->vap_index >= MAX_VAP) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid vap_index %d for radio index %d\n",
                    __func__, __LINE__, vap->vap_index, r_idx);
                continue;
            }

            if (isVapSTAMesh(vap->vap_index)) {
                continue;
            }

            original_mld_enable[vap->vap_index] = vap->u.bss_info.mld_info.common_info.mld_enable;
            original_link_id[vap->vap_index] = vap->u.bss_info.mld_info.common_info.mld_link_id;
            original_encr[vap->vap_index] = vap->u.bss_info.security.encr;
        }
    }

    update_mld_groups(NULL, NULL, 0, WIFI_CTRL);

    for (r_idx = 0; r_idx < getNumberRadios(); r_idx++) {
        bool vap_setting_changed = false;

        mgr_vap_map = get_wifidb_vap_map(r_idx);
        if (mgr_vap_map == NULL) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d: Failed to get mgr_vap_map for radio index %d\n", __func__, __LINE__, r_idx);
            continue;
        }

        for (k = 0; k < mgr_vap_map->num_vaps; k++) {
            wifi_vap_info_t *vap = &mgr_vap_map->vap_array[k];
            if (vap->vap_index >= MAX_VAP) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid vap_index %d for radio index %d\n",
                    __func__, __LINE__, vap->vap_index, r_idx);
                continue;
            }

            if (isVapSTAMesh(vap->vap_index)) {
                continue;
            }

            if (original_mld_enable[vap->vap_index] !=
                    vap->u.bss_info.mld_info.common_info.mld_enable ||
                original_link_id[vap->vap_index] !=
                    vap->u.bss_info.mld_info.common_info.mld_link_id ||
                original_encr[vap->vap_index] !=
                    vap->u.bss_info.security.encr) {
                wifi_util_dbg_print(WIFI_CTRL,
                    "%s:%d: MLO VAP %d settings changed for radio index %d\n", __func__, __LINE__, vap->vap_index, r_idx);
                vap_setting_changed = true;
                break;
            }
        }

        if (vap_setting_changed) {
            rdk_wifi_vap_info_t *rdk_vaps = get_wifidb_rdk_vaps(r_idx);
            if (rdk_vaps != NULL) {
                wifidb_update_wifi_vap_config(r_idx, mgr_vap_map, rdk_vaps);
                wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Updated MLD group info for radio index %d\n", __func__, __LINE__, r_idx);
            }
        }
    }
}
#endif /* CONFIG_IEEE80211BE */

int validate_and_sync_private_vap_credentials()
{
    uint8_t num_of_radios = getNumberRadios();
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    UINT radio_index = 0;
    wifi_vap_info_map_t *wifi_vap_map = NULL;
    UINT i = 0;
    int rc = 0;
    char *pTmp = NULL;
    bool default_private_credentials = false;
    char default_ssid[128] = { 0 }, default_password[128] = { 0 };
    raw_data_t data = { 0 };

    rc = get_bus_descriptor()->bus_data_get_fn(&g_wifi_mgr->ctrl.handle,
        LAST_REBOOT_REASON_NAMESPACE, &data);
    if (data.data_type != bus_data_type_string) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d '%s' bus_data_get_fn failed with data_type:%d, status:%d\n", __func__, __LINE__,
            LAST_REBOOT_REASON_NAMESPACE, data.data_type, rc);
        get_bus_descriptor()->bus_data_free_fn(&data);
        return rc;
    }

    pTmp = (char *)data.raw_data.bytes;

    wifi_util_info_print(WIFI_CTRL, "Last reboot reason is %s\n", pTmp);
    if (strcmp(pTmp, "factory-reset") && strcmp(pTmp, "WPS-Factory-Reset")) {

        get_ssid_from_device_mac(default_ssid);

        for (radio_index = 0; radio_index < num_of_radios && !default_private_credentials;
             radio_index++) {

            wifi_vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(radio_index);
            for (i = 0; i < wifi_vap_map->num_vaps; i++) {

                if (strncmp(wifi_vap_map->vap_array[i].vap_name, "private_ssid",
                        strlen("private_ssid")) == 0) {

                    wifi_hal_get_default_keypassphrase(default_password,
                        wifi_vap_map->vap_array[i].vap_index);

                    if ((strcmp(wifi_vap_map->vap_array[i].u.bss_info.ssid, default_ssid) == 0) ||
                        ((strcmp(wifi_vap_map->vap_array[i].u.bss_info.security.u.key.key,
                              default_password) == 0))) {

                        wifi_util_error_print(WIFI_CTRL, "private vaps have default credentials\n");
                        default_private_credentials = true;
                        break;
                    }
                }
            }
        }
        wifi_util_info_print(WIFI_CTRL, "Private vaps credentials= %d and reboot reason =%s\n",
            default_private_credentials, pTmp);
        if (default_private_credentials) {
            rc = get_bus_descriptor()->bus_set_string_fn(&g_wifi_mgr->ctrl.handle,
                SUBDOC_FORCE_RESET, PRIVATE_SUB_DOC);
            if (rc != bus_error_success) {
                wifi_util_error_print(WIFI_MGR,
                    "[%s:%d] bus: bus_set_string_fn error in setting: %s\n", __func__, __LINE__,
                    SUBDOC_FORCE_RESET);
                get_stubs_descriptor()->v_secure_system_fn(
                    "touch /tmp/sw_upgrade_private_defaults");
                get_bus_descriptor()->bus_data_free_fn(&data);
                return RETURN_ERR;
            }
            wifi_util_info_print(WIFI_CTRL,
                "Force Reset called on %s because privatevap vap credentials are default \n",
                PRIVATE_SUB_DOC);
        }
    }

    get_bus_descriptor()->bus_data_free_fn(&data);

    return RETURN_OK;
}

int start_wifi_ctrl(wifi_ctrl_t *ctrl)
{
    int monitor_ret = 0;

    monitor_ret = init_wifi_monitor();

    init_wireless_interface_mac();

#if defined(CONFIG_IEEE80211BE)
    init_wifi_mld_groups();
#endif

    init_repurposed_vap_config();

    start_wifi_services();

    ctrl->webconfig_state = ctrl_webconfig_state_vap_all_cfg_rsp_pending;
    telemetry_bootup_time_wifibroadcast(); //Telemetry Marker for btime_wifibcast_split

    /* Check for whether Log_Upload was enabled or not
       If Enabled add cron job to do log upload */
    check_log_upload_cron_job();

    /* start wifi apps */
    wifi_hal_platform_post_init();

#ifdef ONEWIFI_MOTION_APP_SUPPORT
    if (start_motion_cpu_monitor_thread() != RETURN_OK) {
        wifi_util_error_print(WIFI_SENSING, "%s:%d Failed to start motion cpu monitor thread\n", __func__, __LINE__);
    }
#endif

#if defined(CONFIG_IEEE80211BE) && !defined(CONFIG_GENERIC_MLO)
    update_mlo_rfc_enable(true);
#endif
    if (monitor_ret == 0) {
        //Start Wifi Monitor Thread
        start_wifi_health_monitor_thread();
    } else {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Failed to start Wifi Monitor\n", __func__, __LINE__);
    }

#ifdef ONEWIFI_ANALYTICS_APP_SUPPORT
    apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_start, NULL);
#endif

#ifdef ONEWIFI_CAC_APP_SUPPORT
    apps_mgr_cac_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_start, NULL, 0);
#endif
    wifi_rfc_dml_parameters_t *rfc_param = get_ctrl_rfc_parameters();

    if (rfc_param->multiap_rfc) {
        apps_mgr_multiap_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_start, NULL, 0);
    }

    if ((ctrl->network_mode == rdk_dev_mode_type_em_node || ctrl->network_mode == rdk_dev_mode_type_em_colocated_node
        || ctrl->rf_status_down == true)) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d start link quality app, network_mode:%d rf_status_down:%d\n",
            __func__, __LINE__, ctrl->network_mode, ctrl->rf_status_down);
        apps_mgr_link_quality_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_start, NULL, 0);
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d stop link quality app, network_mode:%d rf_status_down:%d\n",
            __func__, __LINE__, ctrl->network_mode, ctrl->rf_status_down);
    }

    ctrl_queue_timeout_scheduler_tasks(ctrl);
    ctrl->webconfig_state = ctrl_webconfig_state_associated_clients_full_cfg_rsp_pending;
    webconfig_send_full_associate_status(ctrl);
    ctrl->exit_ctrl = false;
    ctrl->ctrl_initialized = true;

    wifi_util_info_print(WIFI_CTRL, "%s:%d: ctrl_initialized set true\n", __func__, __LINE__);
    update_wifi_init_data_ready_file(ctrl);
    init_ignite_function();
    register_endpoint_components(ctrl);
    ctrl_queue_loop(ctrl);
    remove_wifi_init_data_ready_file();

#ifdef ONEWIFI_ANALYTICS_APP_SUPPORT
    apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_stop, NULL);
#endif

#ifdef ONEWIFI_CAC_APP_SUPPORT
    apps_mgr_cac_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_stop, NULL, 0);
#endif
    wifi_util_info_print(WIFI_CTRL,"%s:%d Exited queue_wifi_ctrl_task.\n",__FUNCTION__,__LINE__);
    return RETURN_OK;
}

bool check_wifi_csa_sched_timeout_active_status(wifi_ctrl_t *l_ctrl)
{
    unsigned int index = 0;
    wifi_scheduler_id_t  *sched_id = &l_ctrl->wifi_sched_id;

    for (index = 0; index < getNumberRadios(); index++) {
        if (sched_id->wifi_csa_sched_handler_id[index] != 0) {
            return true;
        }
    }

    return false;
}

bool check_wifi_radio_sched_timeout_active_status(wifi_ctrl_t *l_ctrl)
{
    unsigned int index = 0;
    wifi_scheduler_id_t  *sched_id = &l_ctrl->wifi_sched_id;

    for (index = 0; index < getNumberRadios(); index++) {
        if (sched_id->wifi_radio_sched_handler_id[index] != 0) {
            return true;
        }
    }

    return false;
}

static void update_wifi_init_data_ready_file(wifi_ctrl_t *ctrl)
{
    unsigned int index;
    int fd;

    if (ctrl == NULL || !ctrl->ctrl_initialized) {
        return;
    }

    for (index = 0; index < getNumberRadios(); index++) {
        if (ctrl->acs_pending[index] ||
            ctrl->wifi_sched_id.wifi_radio_sched_handler_id[index] != 0) {
            return;
        }
    }

    fd = open(WIFI_INIT_DATA_READY_FILE, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) {
        if (errno != EEXIST) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to create %s errno:%d\n",
                __func__, __LINE__, WIFI_INIT_DATA_READY_FILE, errno);
        }
        return;
    }

    close(fd);
    wifi_util_info_print(WIFI_CTRL, "%s:%d: created %s\n", __func__, __LINE__,
        WIFI_INIT_DATA_READY_FILE);
}

static void remove_wifi_init_data_ready_file(void)
{
    if (unlink(WIFI_INIT_DATA_READY_FILE) != 0 && errno != ENOENT) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to remove %s errno:%d\n",
            __func__, __LINE__, WIFI_INIT_DATA_READY_FILE, errno);
    }
}

bool check_wifi_csa_sched_timeout_active_status_of_radio_index(wifi_ctrl_t *l_ctrl, int radio_index)
{
    wifi_scheduler_id_t *sched_id = &l_ctrl->wifi_sched_id;

    if (radio_index < 0 || radio_index >= (int)getNumberRadios()) {
        // Invalid index
        return false;
    }

    if (sched_id->wifi_csa_sched_handler_id[radio_index] != 0) {
        return true;
    }
    return false;
}

bool check_wifi_radio_sched_timeout_active_status_of_radio_index(wifi_ctrl_t *l_ctrl,
    int radio_index)
{
    wifi_scheduler_id_t *sched_id = &l_ctrl->wifi_sched_id;

    if (radio_index < 0 || radio_index >= (int)getNumberRadios()) {
        // Invalid index
        return false;
    }

    if (sched_id->wifi_radio_sched_handler_id[radio_index] != 0) {
        return true;
    }
    return false;
}

bool check_wifi_vap_sched_timeout_active_status(wifi_ctrl_t *l_ctrl, BOOL (*cb)(UINT apIndex))
{
    unsigned int index = 0;
    wifi_scheduler_id_t  *sched_id = &l_ctrl->wifi_sched_id;

    for (index = 0; index < getTotalNumberVAPs(); index++) {
        if (cb(index) != FALSE && sched_id->wifi_vap_sched_handler_id[index] != 0) {
            return true;
        }
    }

    return false;
}

bool check_wifi_multivap_sched_timeout_active_status(wifi_ctrl_t *l_ctrl, int radio_index)
{
    //TBD: Check all the sched handler of the VAP associated with the radio_index

    // Currently returning false
    return false;
}

void resched_data_to_ctrl_queue()
{
    wifi_ctrl_t *l_ctrl;
    l_ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    webconfig_subdoc_data_t *queue_data;
    char *str;

    if((l_ctrl->vif_apply_pending_queue != NULL) && (queue_count(l_ctrl->vif_apply_pending_queue) != 0)) {
        // dequeue data
        while (queue_count(l_ctrl->vif_apply_pending_queue)) {
            queue_data = queue_pop(l_ctrl->vif_apply_pending_queue);
            if (queue_data == NULL) {
                continue;
            }
            str = queue_data->u.encoded.raw;
            apps_mgr_analytics_event(&l_ctrl->apps_mgr, wifi_event_type_webconfig, wifi_event_webconfig_data_resched_to_ctrl_queue, queue_data);
            push_event_to_ctrl_queue(str, strlen(str), wifi_event_type_webconfig, wifi_event_webconfig_data_resched_to_ctrl_queue, NULL);

            //Free the allocated memory
            webconfig_data_free(queue_data);
            if (queue_data) {
                free(queue_data);
            }
        }
    }
}

int wifi_sched_timeout(void *arg)
{
    int *handler_id;
    wifi_ctrl_t *l_ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_scheduler_id_t  *sched_id = &l_ctrl->wifi_sched_id;
    wifi_scheduler_id_arg_t *args = (wifi_scheduler_id_arg_t *)arg;

    if (args == NULL) {
        return TIMER_TASK_ERROR;
    }

    switch(args->type) {
        case wifi_csa_sched:
            handler_id = sched_id->wifi_csa_sched_handler_id;
            break;
        case wifi_radio_sched:
            handler_id = sched_id->wifi_radio_sched_handler_id;
            break;
        case wifi_vap_sched:
            handler_id = sched_id->wifi_vap_sched_handler_id;
            break;
        case wifi_acs_sched:
            handler_id = sched_id->wifi_acs_sched_handler_id;
            break;
        default:
            wifi_util_error_print(WIFI_CTRL, "%s:%d: wifi index:%d invalid type:%d\n", __func__, __LINE__, args->index, args->type);
            free(args);
            return TIMER_TASK_ERROR;
    }

    wifi_util_info_print(WIFI_CTRL,"%s:%d - wifi index:%d type:%d scheduler timeout\r\n",
                                    __func__, __LINE__, args->index, args->type);
    handler_id[args->index] = 0;

    if (args->type == wifi_csa_sched) {
        resched_data_to_ctrl_queue();
    } else if ((check_wifi_csa_sched_timeout_active_status(l_ctrl) == false)
        && (args->type == wifi_vap_sched)) {
        resched_data_to_ctrl_queue();
    }
    if (args->type == wifi_acs_sched) {
        l_ctrl->acs_pending[args->index] = false; // Clearing acs_pending flag
    }

    update_wifi_init_data_ready_file(l_ctrl);
    free(args);
    return TIMER_TASK_COMPLETE;
}

void start_wifi_sched_timer(unsigned int index, wifi_ctrl_t *l_ctrl, wifi_scheduler_type_t type)
{
    int *handler_id;
    unsigned int handler_index, vap_array_index;
    wifi_scheduler_id_arg_t *args;
    wifi_scheduler_id_t  *sched_id = &l_ctrl->wifi_sched_id;
    wifi_mgr_t *mgr = get_wifimgr_obj();

    switch(type) {
        case wifi_csa_sched:
            handler_id = sched_id->wifi_csa_sched_handler_id;
            handler_index = index;
            break;
        case wifi_radio_sched:
            handler_id = sched_id->wifi_radio_sched_handler_id;
            handler_index = index;
            break;
        case wifi_vap_sched:
            handler_id = sched_id->wifi_vap_sched_handler_id;
            VAP_ARRAY_INDEX(vap_array_index, mgr->hal_cap, index);
            handler_index = vap_array_index;
            break;
        case wifi_acs_sched:
            handler_id = sched_id->wifi_acs_sched_handler_id;
            handler_index = index;
            break;
        default:
            wifi_util_error_print(WIFI_CTRL, "%s:%d: wifi index:%d invalid type:%d\n", __func__, __LINE__, index, type);
            return;
    }

    if (handler_id[handler_index] == 0) {
        wifi_util_info_print(WIFI_CTRL,"%s:%d - start wifi index:%d type:%d scheduler timer\r\n",
            __func__, __LINE__, handler_index, type);

        if ((args = calloc(1, sizeof(wifi_scheduler_id_arg_t))) == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: Unable to allocate memory!\n", __func__, __LINE__);
            return;
        }

        args->type = type;
        args->index = handler_index;

        if(type == wifi_csa_sched) {
            scheduler_add_timer_task(l_ctrl->sched, FALSE, &handler_id[handler_index],
                wifi_sched_timeout, args, MAX_WIFI_SCHED_CSA_TIMEOUT, 1, FALSE);
        } else {
            scheduler_add_timer_task(l_ctrl->sched, FALSE, &handler_id[handler_index],
                wifi_sched_timeout, args, MAX_WIFI_SCHED_TIMEOUT, 1, FALSE);
        }
    } else {
        wifi_util_info_print(WIFI_CTRL,"%s:%d - Already wifi index:%d type:%d scheduler timer started\r\n",
                                __func__, __LINE__, handler_index, type);
    }
}

void hotspot_cfg_sem_signal(bool status)
{
    wifi_ctrl_t *ctrl = NULL;

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if (ctrl->hotspot_sem_param.is_init == true) {
        pthread_mutex_lock(&ctrl->hotspot_sem_param.lock);
        ctrl->hotspot_sem_param.cfg_status = status;
        pthread_cond_signal(&ctrl->hotspot_sem_param.cond);
        pthread_mutex_unlock(&ctrl->hotspot_sem_param.lock);
    }
}

bool hotspot_cfg_sem_wait_duration(uint32_t time_in_sec)
{
    struct timespec ts;
    int ret;
    bool status = false;

    wifi_ctrl_t *ctrl = NULL;

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl->hotspot_sem_param.is_init == false) {
        pthread_condattr_t  cond_attr;
        pthread_condattr_init(&cond_attr);
        pthread_condattr_setclock(&cond_attr, CLOCK_MONOTONIC);
        pthread_cond_init(&ctrl->hotspot_sem_param.cond, &cond_attr);
        pthread_condattr_destroy(&cond_attr);
        pthread_mutex_init(&ctrl->hotspot_sem_param.lock, NULL);
        ctrl->hotspot_sem_param.is_init = true;
    }
    clock_gettime(CLOCK_MONOTONIC, &ts);

    /* Add wait duration*/
    ts.tv_sec += time_in_sec;

    pthread_mutex_lock(&ctrl->hotspot_sem_param.lock);
    ret = pthread_cond_timedwait(&ctrl->hotspot_sem_param.cond, &ctrl->hotspot_sem_param.lock, &ts);
    if (ret == 0) {
        status = ctrl->hotspot_sem_param.cfg_status;
    }

    pthread_mutex_unlock(&ctrl->hotspot_sem_param.lock);

    ctrl->hotspot_sem_param.is_init = false;
    pthread_mutex_destroy(&ctrl->hotspot_sem_param.lock);
    pthread_cond_destroy(&ctrl->hotspot_sem_param.cond);

    return status;
}

void stop_wifi_sched_timer(unsigned int index, wifi_ctrl_t *l_ctrl, wifi_scheduler_type_t type)
{
    int *handler_id;
    unsigned int handler_index, vap_array_index;
    wifi_scheduler_id_t  *sched_id = &l_ctrl->wifi_sched_id;
    wifi_mgr_t *mgr = get_wifimgr_obj();

    switch(type) {
        case wifi_csa_sched:
            handler_id = sched_id->wifi_csa_sched_handler_id;
            handler_index = index;
            break;
        case wifi_radio_sched:
            handler_id = sched_id->wifi_radio_sched_handler_id;
            handler_index = index;
            break;
        case wifi_vap_sched:
            handler_id = sched_id->wifi_vap_sched_handler_id;
            VAP_ARRAY_INDEX(vap_array_index, mgr->hal_cap, index);
            handler_index = vap_array_index;
            break;
        case wifi_acs_sched:
            handler_id = sched_id->wifi_acs_sched_handler_id;
            handler_index = index;
            break;
        default:
            wifi_util_error_print(WIFI_CTRL, "%s:%d: wifi index:%d invalid type:%d\n", __func__, __LINE__, index, type);
            return;
   }

    if (handler_id[handler_index] != 0) {
        wifi_util_info_print(WIFI_CTRL,"%s:%d - stop wifi index:%d type:%d scheduler timer\r\n", __func__, __LINE__, handler_index, type);
        scheduler_free_timer_task_arg(l_ctrl->sched, handler_id[handler_index]);
        scheduler_cancel_timer_task(l_ctrl->sched, handler_id[handler_index]);
        handler_id[handler_index] = 0;

        if (type == wifi_csa_sched) {
            resched_data_to_ctrl_queue();
        }
        if (type == wifi_acs_sched) {
            l_ctrl->acs_pending[handler_index] = false; // Clearing acs_pending flag
        }
    }

    update_wifi_init_data_ready_file(l_ctrl);
}

#if defined(FEATURE_SUPPORT_ACL_SELFHEAL)
int sync_wifi_hal_hotspot_vap_mac_entry_with_db(void)
{
    mac_addr_str_t mac_str;
    mac_address_t acl_device_mac;
    acl_entry_t *acl_entry;
    // hotspot open 5g VAP index
    uint8_t vap_index = 5;
    uint32_t acl_hal_count = 0, acl_db_count = 0;
    uint8_t acl_count= 0;
    rdk_wifi_vap_info_t *rdk_vap_info = NULL;
    int ret;

    rdk_vap_info = get_wifidb_rdk_vap_info(vap_index);
    if ((rdk_vap_info == NULL) || (rdk_vap_info->acl_map == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: idk vap_info get failure for Vap:%d\n", __func__, __LINE__, vap_index);
        return RETURN_ERR;
    }

    acl_db_count  = hash_map_count(rdk_vap_info->acl_map);
#ifdef NL80211_ACL
    ret = wifi_hal_getApAclDeviceNum(vap_index, &acl_hal_count);
#else
    ret = wifi_getApAclDeviceNum(vap_index, &acl_hal_count);
#endif

    if (ret != RETURN_OK) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: wifi get ap acl device count failure:%d hal acl count:%d\r\n", __func__, __LINE__, ret, acl_hal_count);
    }

    if ((acl_db_count == 0) || (acl_db_count == acl_hal_count)) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: acl_db_count = %d acl_hal_count = %d\r\n", __func__, __LINE__, acl_db_count, acl_hal_count);
        return RETURN_OK;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d: mismatch in mac filter entries, hal_count:%d db_count:%d\r\n", __func__, __LINE__, acl_hal_count, acl_db_count);

    acl_entry = hash_map_get_first(rdk_vap_info->acl_map);
    while(acl_entry != NULL && acl_count < MAX_ACL_COUNT ) {
        memcpy(&acl_device_mac,&acl_entry->mac,sizeof(mac_address_t));
        to_mac_str(acl_device_mac, mac_str);
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: calling wifi_addApAclDevice for mac %s vap_index %d\n", __func__, __LINE__, mac_str, vap_index);
#ifdef NL80211_ACL
        if (wifi_hal_addApAclDevice(vap_index, (CHAR *) mac_str) != RETURN_OK) {
#else
        if (wifi_addApAclDevice(vap_index, (CHAR *) mac_str) != RETURN_OK) {
#endif
            wifi_util_error_print(WIFI_CTRL,"%s:%d wifi_addApAclDevice failed. vap_index:%d MAC:'%s'\n", __func__, __LINE__, vap_index, mac_str);
        }
        acl_entry = hash_map_get_next(rdk_vap_info->acl_map,acl_entry);
        acl_count++;
    }

    return RETURN_OK;
}

static int sync_wifi_hal_hotspot_vap_mac_entry(void *arg)
{
    sync_wifi_hal_hotspot_vap_mac_entry_with_db();
    return TIMER_TASK_COMPLETE;
}
#endif

static int bus_check_and_subscribe_events(void* arg)
{
    wifi_ctrl_t *ctrl = NULL;

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

#if defined(ONEWIFI_FEATURE_SUBSCRIBE_FLAGS)
    ctrl->mesh_status_subscribed = true;
    ctrl->device_mode_subscribed = true;
    ctrl->mesh_keep_out_chans_subscribed = true;
#endif

    if ((ctrl->bus_events_subscribed == false) ||
        (ctrl->device_mode_subscribed == false) || (ctrl->active_gateway_check_subscribed == false) ||
        (ctrl->hotspot_status_subscribed && ctrl->device_tunnel_status_subscribed == false) ||
        (ctrl->device_wps_test_subscribed == false) ||
        (ctrl->test_device_mode_subscribed == false) || (ctrl->mesh_status_subscribed == false) ||
        (ctrl->marker_list_config_subscribed == false) || (ctrl->mesh_keep_out_chans_subscribed == false) ||
        (ctrl->hotspot_client_dhcp_failure_subscribed == false)
#if defined(RDKB_EXTENDER_ENABLED)
        || (ctrl->eth_bh_status_subscribed == false)
#endif
        ) {
        bus_subscribe_events(ctrl);
    }
    return TIMER_TASK_COMPLETE;
}

static int sta_connectivity_selfheal(void* arg)
{
    wifi_ctrl_t *ctrl = NULL;
    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl->rf_status_down == true) {
        wifi_util_dbg_print(WIFI_CTRL,"%s %d Selfheal disabled during ignite mode\n", __func__, __LINE__);
        return TIMER_TASK_COMPLETE;
    }
    vap_svc_t *ext_svc;
    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    if (is_sta_enabled()) {
        // check sta connectivity selfheal
        sta_selfheal_handing(ctrl, ext_svc);
    }
    return TIMER_TASK_COMPLETE;
}

static int run_greylist_event(void *arg)
{
    bool greylist_flag = false;

    greylist_flag = check_for_greylisted_mac_filter();
    if (greylist_flag) {
        wifi_util_dbg_print(WIFI_CTRL,"greylist_mac present\n");
        remove_xfinity_acl_entries(false,false);
    }
    return TIMER_TASK_COMPLETE;
}

static int run_analytics_event(void* arg)
{
    wifi_ctrl_t *ctrl = NULL;

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_timeout, NULL);

    return TIMER_TASK_COMPLETE;
}

#ifdef ONEWIFI_CAC_APP_SUPPORT
static int run_cac_event(void* arg)
{
    wifi_ctrl_t *ctrl = NULL;

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    apps_mgr_cac_event(&ctrl->apps_mgr, wifi_event_type_exec, wifi_event_exec_timeout, NULL, 0);

    return TIMER_TASK_COMPLETE;
}
#endif

static int pending_states_webconfig_analyzer(void *arg)
{
    wifi_ctrl_t *ctrl = NULL;

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    webconfig_analyze_pending_states(ctrl);
    return TIMER_TASK_COMPLETE;
}

static void ctrl_queue_timeout_scheduler_tasks(wifi_ctrl_t *ctrl)
{
#ifdef ONEWIFI_ANALYTICS_APP_SUPPORT
    scheduler_add_timer_task(ctrl->sched, FALSE, NULL, run_analytics_event, NULL, (ANAYLYTICS_PERIOD * 1000), 0, FALSE);
#endif

#ifdef ONEWIFI_CAC_APP_SUPPORT
    scheduler_add_timer_task(ctrl->sched, FALSE, NULL, run_cac_event, NULL, (CAC_PERIOD * 1000), 0, FALSE);
#endif
    scheduler_add_timer_task(ctrl->sched, FALSE, NULL, run_greylist_event, NULL, (GREYLIST_CHECK_IN_SECONDS * 1000), 0, FALSE);
    scheduler_add_timer_task(ctrl->sched, FALSE, NULL, sta_connectivity_selfheal, NULL, (STA_CONN_RETRY_TIMEOUT * 1000), 0, FALSE);
    scheduler_add_timer_task(ctrl->sched, FALSE, NULL, bus_check_and_subscribe_events, NULL, (ctrl->poll_period * 1000), 0, FALSE);
    scheduler_add_timer_task(ctrl->sched, FALSE, NULL, pending_states_webconfig_analyzer, NULL, (ctrl->poll_period * 1000), 0, FALSE);

#if defined(FEATURE_SUPPORT_ACL_SELFHEAL)
    scheduler_add_timer_task(ctrl->sched, FALSE, NULL, sync_wifi_hal_hotspot_vap_mac_entry, NULL, (HOTSPOT_VAP_MAC_FILTER_ENTRY_SYNC * 1000), 0, FALSE);
#endif
    wifi_util_dbg_print(WIFI_CTRL, "%s():%d Ctrl queue timeout tasks scheduled\n", __FUNCTION__, __LINE__);
}

wifi_radio_index_t get_wifidb_radio_index(uint8_t radio_index)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    if ((radio_index < getNumberRadios())) {
        return g_wifi_mgr->radio_config[radio_index].vaps.radio_index;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d\n", __FUNCTION__, radio_index);
        return RETURN_ERR;
    }
}

rdk_wifi_vap_info_t* get_wifidb_rdk_vap_info(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index) == -1) {
        wifi_util_dbg_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    if ((radio_index < getNumberRadios()) && (vap_index < getNumberVAPsPerRadio(radio_index))) {
        return &g_wifi_mgr->radio_config[radio_index].vaps.rdk_vap_array[vap_index];
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio or vap index %d\n", __FUNCTION__, radio_index);
        return NULL;
    }
}

rdk_wifi_vap_info_t* get_wifidb_rdk_vaps(uint8_t radio_index)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();

    if (radio_index < getNumberRadios()) {
        return g_wifi_mgr->radio_config[radio_index].vaps.rdk_vap_array;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d\n", __FUNCTION__, radio_index);
        return NULL;
    }
}

ignite_config_t *get_ignite_config_by_name(char *ignite_name)
{
    if ((ignite_name == NULL) || (strlen(ignite_name) == 0)) {
        wifi_util_error_print(WIFI_CTRL, "%s %d Ignite name is NUll or empty\n", __func__, __LINE__);
        return NULL;
    }
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    unsigned int radio_index = getNumberRadios();
    for (unsigned int i =0; i < radio_index; i++) {
        wifi_util_dbg_print(WIFI_CTRL, "%s %d Input : %s Ignite : %s\n", __func__, __LINE__, ignite_name, g_wifi_mgr->ignite_config[i].ignite_name);
        if (strcmp(g_wifi_mgr->ignite_config[i].ignite_name, ignite_name) == 0) {
            return &g_wifi_mgr->ignite_config[i];
        }
    } 
    return NULL;
}

wifi_vap_info_map_t* get_wifidb_vap_map(uint8_t radio_index)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    if (radio_index < getNumberRadios()) {
        return &g_wifi_mgr->radio_config[radio_index].vaps.vap_map;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d\n", __FUNCTION__, radio_index);
        return NULL;
    }
}

wifi_radio_operationParam_t* get_wifidb_radio_map(uint8_t radio_index)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    if (radio_index < getNumberRadios()) {
        return &g_wifi_mgr->radio_config[radio_index].oper;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d\n", __FUNCTION__, radio_index);
        return NULL;
    }
}

wifi_radio_feature_param_t* get_wifidb_radio_feat_map(uint8_t radio_index)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    if (radio_index < getNumberRadios()) {
        return &g_wifi_mgr->radio_config[radio_index].feature;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d\n", __FUNCTION__, radio_index);
        return NULL;
    }
}

ignite_config_t* get_wifidb_ignite_config(uint8_t radio_index)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    if (radio_index < getNumberRadios()) { 
        return &g_wifi_mgr->ignite_config[radio_index];
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d\n", __FUNCTION__, radio_index);
        return NULL;
    }  
}

wifi_GASConfiguration_t* get_wifidb_gas_config(void)
{
     wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
     return &g_wifi_mgr->global_config.gas_config;
}

wifi_global_param_t* get_wifidb_wifi_global_param(void)
{
     wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
     return &g_wifi_mgr->global_config.global_parameters;
}

wifi_global_config_t* get_wifidb_wifi_global_config(void)
{
     wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
     return &g_wifi_mgr->global_config;
}

wifi_vap_info_map_t * Get_wifi_object(uint8_t radio_index)
{
    return get_wifidb_vap_map(radio_index);
}

wifi_GASConfiguration_t * Get_wifi_gas_conf_object(void)
{
    return get_wifidb_gas_config();
}

wifi_interworking_t * Get_wifi_object_interworking_parameter(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }

    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if (l_vap_maps == NULL || vap_index >= getNumberVAPsPerRadio(radio_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index].u.bss_info.interworking;
}

wifi_preassoc_control_t * Get_wifi_object_preassoc_ctrl_parameter(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }

    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if (l_vap_maps == NULL || vap_index >= getNumberVAPsPerRadio(radio_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index].u.bss_info.preassoc;
}

wifi_postassoc_control_t * Get_wifi_object_postassoc_ctrl_parameter(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }

    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if (l_vap_maps == NULL || vap_index >= getNumberVAPsPerRadio(radio_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index].u.bss_info.postassoc;
}

wifi_vap_security_t * Get_wifi_object_bss_security_parameter(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index) == -1) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }

    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if (l_vap_maps == NULL || vap_index >= getNumberVAPsPerRadio(radio_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index].u.bss_info.security;
}

wifi_vap_security_t * Get_wifi_object_sta_security_parameter(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index) == -1) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }
    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if (l_vap_maps == NULL || vap_index >= MAX_NUM_VAP_PER_RADIO) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index].u.sta_info.security;
}

wifi_front_haul_bss_t * Get_wifi_object_bss_parameter(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index) == -1) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }
    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if(l_vap_maps == NULL || vap_index >= getNumberVAPsPerRadio(radio_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index].u.bss_info;
}

wifi_back_haul_sta_t * get_wifi_object_sta_parameter(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index) == -1) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }
    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if(l_vap_maps == NULL || vap_index >= getMaxNumberVAPsPerRadio(radio_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index].u.sta_info;
}

wifi_vap_info_t* get_wifidb_vap_parameters(uint8_t vapIndex)
{
    uint8_t radio_index = 0, vap_index = 0;
    if (get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, &radio_index, &vap_index) == -1) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid VAP index %u\n", __func__, vapIndex);
        return NULL;
    }
    wifi_vap_info_map_t *l_vap_maps = get_wifidb_vap_map(radio_index);
    if (l_vap_maps == NULL || vap_index >= getMaxNumberVAPsPerRadio(radio_index)) {
        wifi_util_error_print(WIFI_CTRL, "%s: wrong radio_index %d vapIndex:%d \n", __FUNCTION__, radio_index, vapIndex);
        return NULL;
    }
    return &l_vap_maps->vap_array[vap_index];
}

int get_wifi_vap_network_status(uint8_t vapIndex, bool *status)
{
    int ret;
    int retval = RETURN_ERR;
    wifi_vap_info_t *vap_cfg = NULL;
    rdk_wifi_vap_info_t rdk_vap_cfg;
    char vap_name[32];
    memset(vap_name, 0, sizeof(vap_name));

    vap_cfg = (wifi_vap_info_t *)malloc(sizeof(wifi_vap_info_t));
    if (vap_cfg == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    memset(vap_cfg, 0, sizeof(wifi_vap_info_t));

    ret = convert_vap_index_to_name(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, vapIndex, vap_name);
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failure convert vap-index to name vapIndex:%d\n", __func__, __LINE__, vapIndex);
        goto cleanup;
    }
    ret = wifidb_get_wifi_vap_info(vap_name, vap_cfg, &rdk_vap_cfg);
    if (ret != RETURN_OK) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d wifiDb get vapInfo failure :vap_name:%s \n", __func__, __LINE__, vap_name);
        wifi_front_haul_bss_t *bss_param = Get_wifi_object_bss_parameter(vapIndex);
        if(bss_param != NULL) {
            *status = bss_param->enabled;
            retval = RETURN_OK;
        } else {
            wifi_util_error_print(WIFI_CTRL, "%s:%d bss_param null for vapIndex:%d \n", __func__, __LINE__, vapIndex);
        }
        goto cleanup;
    }
    *status = vap_cfg->u.bss_info.enabled;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d vap_info: vap_name:%s vap_index:%d, bss_status:%d\n", __func__, __LINE__, vap_name, vapIndex, *status);
    retval = RETURN_OK;

cleanup:
    if (vap_cfg != NULL) {
        free(vap_cfg);
        vap_cfg = NULL;
    }
    return retval;
}

int get_wifi_mesh_sta_network_status(uint8_t vapIndex, bool *status)
{
    wifi_back_haul_sta_t *sta_param = get_wifi_object_sta_parameter(vapIndex);
    if(sta_param != NULL) {
        *status = sta_param->enabled;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d sta_param null for vapIndex:%d \n", __func__, __LINE__, vapIndex);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

bool get_wifi_mesh_vap_enable_status(void)
{
    bool status = false;
    int count;
    int vap_index;
    wifi_vap_name_t backhauls[MAX_NUM_RADIOS];

    /* get a list of mesh backhaul names of all radios */
    count = get_list_of_mesh_backhaul(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, sizeof(backhauls)/sizeof(wifi_vap_name_t), backhauls);
    for (int i = 0; i < count; i++) {
        vap_index = convert_vap_name_to_index(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, &backhauls[i][0]);
        get_wifi_vap_network_status(vap_index, &status);
        if (status == true) {
            return true;
        }
    }

    return false;
}
bool get_wifi_public_vap_enable_status(void)
{
    bool status = false;
    unsigned int num_of_radios = getNumberRadios();
    unsigned int i = 0, j = 0;
    wifi_vap_info_map_t *vap_map = NULL;
    mac_address_t zero_mac = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    for (i = 0; i < num_of_radios; i++) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(i);
        if (vap_map == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:failed to get vap map for radio index: %d\n",__FUNCTION__, i);
            return -1;
        }

        for (j = 0; j < vap_map->num_vaps; j++) {
            if (isVapRepurposed(vap_map->vap_array[j].vap_index)) {
                continue;
            }
            if ((isVapHotspotOpen(vap_map->vap_array[j].vap_index) == TRUE)
                || (isVapHotspotSecure(vap_map->vap_array[j].vap_index) == TRUE)) {

                get_wifi_vap_network_status(vap_map->vap_array[j].vap_index, &status);

                if (status == true &&  (memcmp(vap_map->vap_array[j].u.bss_info.bssid, zero_mac, sizeof(mac_address_t)) != 0)) {
                    wifi_util_info_print(WIFI_CTRL,"Public xfinity vap is enabled\n");
                    return true;
                }
            }
        }
    }

    wifi_util_info_print(WIFI_CTRL,"Public xfinity vap is disabled\n");
    return false;
}

int set_wifi_vap_network_status(uint8_t vapIndex, bool status)
{
    wifi_front_haul_bss_t *bss_param = Get_wifi_object_bss_parameter(vapIndex);
    if(bss_param != NULL) {
        bss_param->enabled = status;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d bss_param null for vapIndex:%d \n", __func__, __LINE__, vapIndex);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

int set_wifi_sta_network_status(uint8_t vapIndex, bool status)
{
    wifi_back_haul_sta_t *sta_param = get_wifi_object_sta_parameter(vapIndex);
    if(sta_param != NULL) {
        sta_param->enabled = status;
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d sta_param null for vapIndex:%d \n", __func__, __LINE__, vapIndex);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

void set_wifi_public_vap_enable_status(void)
{
    UINT vap_index;
    int count;
    wifi_vap_name_t hotspots[MAX_NUM_RADIOS];

    count = get_list_of_vap_names(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, hotspots, \
                                  sizeof(hotspots)/sizeof(wifi_vap_name_t), 1, VAP_PREFIX_HOTSPOT);
    for (int i = 0; i < count; i++) {
        vap_index = convert_vap_name_to_index(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, &hotspots[i][0]);
        set_wifi_vap_network_status(vap_index, true);
    }
}

int  get_wifi_rfc_parameters(char *str, void *value)
{
    int ret = RETURN_OK;

    if (!value) {
        return RETURN_ERR;
    }

    wifi_mgr_t *l_wifi_mgr = get_wifimgr_obj();
    wifi_util_dbg_print(WIFI_CTRL, "%s get wifi rfc parameter %s\n", __FUNCTION__, str);
    if ((strcmp(str, RFC_WIFI_PASSPOINT) == 0)) {
        *(bool*)value = l_wifi_mgr->rfc_dml_parameters.wifipasspoint_rfc;
    } else if ((strcmp(str, RFC_WIFI_INTERWORKING) == 0)) {
        *(bool*)value = l_wifi_mgr->rfc_dml_parameters.wifiinterworking_rfc;
    } else if ((strcmp(str, RFC_WIFI_RADIUS_GREYLIST) == 0)) {
        *(bool*)value = l_wifi_mgr->rfc_dml_parameters.radiusgreylist_rfc;
    } else {
        wifi_util_dbg_print(WIFI_CTRL, "%s get wifi rfc parameter not found %s\n", __FUNCTION__, str);
        ret = RETURN_ERR;
    }

    return ret;
}

wifi_rfc_dml_parameters_t* get_wifi_db_rfc_parameters(void)
{
    wifi_mgr_t *p_wifi_db_data = get_wifimgr_obj();
    return &p_wifi_db_data->rfc_dml_parameters;
}

/* DB-mirror cache: kept fresh by callback_Wifi_Wei_Rfc_Config() (OVSDB monitor). */
wei_rfc_dml_parameters_t *get_wifi_db_wei_rfc_parameters(void)
{
    wifi_mgr_t *p_wifi_db_data = get_wifimgr_obj();
    return &p_wifi_db_data->wei_rfc_dml_parameters;
}

/* Ctrl-thread working copy, refreshed from the DB mirror on every call so
 * callers always see the latest committed WEI RFC config. */
wei_rfc_dml_parameters_t *get_ctrl_wei_rfc_parameters(void)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();

    pthread_mutex_lock(&g_wifi_mgr->data_cache_lock);
    memcpy(&ctrl->wei_rfc_params, &g_wifi_mgr->wei_rfc_dml_parameters,
        sizeof(wei_rfc_dml_parameters_t));
    pthread_mutex_unlock(&g_wifi_mgr->data_cache_lock);

    return &ctrl->wei_rfc_params;
}

wifi_rfc_dml_parameters_t *get_ctrl_rfc_parameters(void)
{
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    g_wifi_mgr->ctrl.rfc_params.repurposed_vap_enable =
        g_wifi_mgr->rfc_dml_parameters.repurposed_vap_enable;
    g_wifi_mgr->ctrl.rfc_params.repurposed_vap_security_mode =
        g_wifi_mgr->rfc_dml_parameters.repurposed_vap_security_mode;
    g_wifi_mgr->ctrl.rfc_params.wifipasspoint_rfc =
        g_wifi_mgr->rfc_dml_parameters.wifipasspoint_rfc;
    g_wifi_mgr->ctrl.rfc_params.wifiinterworking_rfc =
        g_wifi_mgr->rfc_dml_parameters.wifiinterworking_rfc;
    g_wifi_mgr->ctrl.rfc_params.radiusgreylist_rfc =
        g_wifi_mgr->rfc_dml_parameters.radiusgreylist_rfc;
    g_wifi_mgr->ctrl.rfc_params.dfsatbootup_rfc = g_wifi_mgr->rfc_dml_parameters.dfsatbootup_rfc;
    g_wifi_mgr->ctrl.rfc_params.dfs_rfc = g_wifi_mgr->rfc_dml_parameters.dfs_rfc;
    g_wifi_mgr->ctrl.rfc_params.wpa3_rfc = g_wifi_mgr->rfc_dml_parameters.wpa3_rfc;
    g_wifi_mgr->ctrl.rfc_params.levl_enabled_rfc = g_wifi_mgr->rfc_dml_parameters.levl_enabled_rfc;
    g_wifi_mgr->ctrl.rfc_params.twoG80211axEnable_rfc =
        g_wifi_mgr->rfc_dml_parameters.twoG80211axEnable_rfc;
    g_wifi_mgr->ctrl.rfc_params.hotspot_open_2g_last_enabled =
        g_wifi_mgr->rfc_dml_parameters.hotspot_open_2g_last_enabled;
    g_wifi_mgr->ctrl.rfc_params.hotspot_open_5g_last_enabled =
        g_wifi_mgr->rfc_dml_parameters.hotspot_open_5g_last_enabled;
    g_wifi_mgr->ctrl.rfc_params.hotspot_open_6g_last_enabled =
        g_wifi_mgr->rfc_dml_parameters.hotspot_open_6g_last_enabled;
    g_wifi_mgr->ctrl.rfc_params.hotspot_secure_2g_last_enabled =
        g_wifi_mgr->rfc_dml_parameters.hotspot_secure_2g_last_enabled;
    g_wifi_mgr->ctrl.rfc_params.hotspot_secure_5g_last_enabled =
        g_wifi_mgr->rfc_dml_parameters.hotspot_secure_5g_last_enabled;
    g_wifi_mgr->ctrl.rfc_params.hotspot_secure_6g_last_enabled =
        g_wifi_mgr->rfc_dml_parameters.hotspot_secure_6g_last_enabled;
    g_wifi_mgr->ctrl.rfc_params.memwraptool_app_rfc =
        g_wifi_mgr->rfc_dml_parameters.memwraptool_app_rfc;
    g_wifi_mgr->ctrl.rfc_params.wifi_offchannelscan_app_rfc =
        g_wifi_mgr->rfc_dml_parameters.wifi_offchannelscan_app_rfc;
    g_wifi_mgr->ctrl.rfc_params.wifi_offchannelscan_sm_rfc =
        g_wifi_mgr->rfc_dml_parameters.wifi_offchannelscan_sm_rfc;
    g_wifi_mgr->ctrl.rfc_params.tcm_enabled_rfc =
        g_wifi_mgr->rfc_dml_parameters.tcm_enabled_rfc;
    g_wifi_mgr->ctrl.rfc_params.tcm_open_2g_rfc =
        g_wifi_mgr->rfc_dml_parameters.tcm_open_2g_rfc;
    g_wifi_mgr->ctrl.rfc_params.tcm_open_5g_rfc =
        g_wifi_mgr->rfc_dml_parameters.tcm_open_5g_rfc;
    g_wifi_mgr->ctrl.rfc_params.tcm_open_6g_rfc =
        g_wifi_mgr->rfc_dml_parameters.tcm_open_6g_rfc;
    g_wifi_mgr->ctrl.rfc_params.tcm_secure_2g_rfc =
        g_wifi_mgr->rfc_dml_parameters.tcm_secure_2g_rfc;
    g_wifi_mgr->ctrl.rfc_params.tcm_secure_5g_rfc =
        g_wifi_mgr->rfc_dml_parameters.tcm_secure_5g_rfc;
    g_wifi_mgr->ctrl.rfc_params.tcm_secure_6g_rfc =
        g_wifi_mgr->rfc_dml_parameters.tcm_secure_6g_rfc;
    g_wifi_mgr->ctrl.rfc_params.wpa3_compatibility_enable =
        g_wifi_mgr->rfc_dml_parameters.wpa3_compatibility_enable;
    g_wifi_mgr->ctrl.rfc_params.csi_analytics_enabled_rfc =
        g_wifi_mgr->rfc_dml_parameters.csi_analytics_enabled_rfc;
    g_wifi_mgr->ctrl.rfc_params.xfi_tel_enable_rfc =
        g_wifi_mgr->rfc_dml_parameters.xfi_tel_enable_rfc;
    g_wifi_mgr->ctrl.rfc_params.multiap_rfc =
        g_wifi_mgr->rfc_dml_parameters.multiap_rfc;
    snprintf(g_wifi_mgr->ctrl.rfc_params.rfc_id, sizeof(g_wifi_mgr->ctrl.rfc_params.rfc_id), "%s", g_wifi_mgr->rfc_dml_parameters.rfc_id);
    return &g_wifi_mgr->ctrl.rfc_params;
}

int get_device_config_list(char *d_list, int size, char *str)
{
    int ret = RETURN_OK;

    if (d_list == NULL) {
        return RETURN_ERR;
    }

    memset(d_list, '\0', size);
    wifi_mgr_t *g_wifidb = get_wifimgr_obj();
    wifi_global_param_t *global_param = &g_wifidb->global_config.global_parameters;

    pthread_mutex_lock(&g_wifidb->data_cache_lock);
    if ((strcmp(str, WIFI_NORMALIZED_RSSI_LIST) == 0)) {
        strncpy(d_list, global_param->normalized_rssi_list, size-1);
    } else if ((strcmp(str, WIFI_SNR_LIST) == 0)) {
        strncpy(d_list, global_param->snr_list, size-1);
    } else if ((strcmp(str, WIFI_CLI_STAT_LIST) == 0)) {
        strncpy(d_list, global_param->cli_stat_list, size-1);
    } else if ((strcmp(str, WIFI_TxRx_RATE_LIST) == 0)) {
        strncpy(d_list, global_param->txrx_rate_list, size-1);
    } else {
        pthread_mutex_unlock(&g_wifidb->data_cache_lock);
        wifi_util_dbg_print(WIFI_CTRL, "%s get %s device list structure data not match:\n", __FUNCTION__, str);
        return RETURN_ERR;
    }
    pthread_mutex_unlock(&g_wifidb->data_cache_lock);

    // NULL check for copied config list
    if (d_list == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d: Failed to get config for %s \n",__func__, __LINE__, str);
        return RETURN_ERR;
    }
    return ret;
}

rdk_wifi_radio_t* find_radio_config_by_index(uint8_t index)
{
    unsigned int i;
    bool found = false;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    uint8_t num_of_radios = getNumberRadios();
    for (i = 0; i < num_of_radios; i++) {
        if (index == wifi_mgr->radio_config[i].vaps.radio_index) {
            found = true;
            break;
        }
    }
    return (found == false)?NULL:&(wifi_mgr->radio_config[i]);
}

int get_sta_ssid_from_radio_config_by_radio_index(unsigned int radio_index, ssid_t ssid)
{
    rdk_wifi_radio_t *radio;
    wifi_vap_info_map_t *map;
    bool found = false;
    unsigned int index, i;

    index = get_sta_vap_index_for_radio(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, radio_index);

    radio = find_radio_config_by_index(radio_index);
    if (radio == NULL) {
        return -1;
    }

    map = &radio->vaps.vap_map;
    for (i = 0; i < map->num_vaps; i++) {
        if (map->vap_array[i].vap_index == index) {
            found = true;
            wifi_util_error_print(WIFI_CTRL,"[%s %d] ssid name : %s\n", __func__, __LINE__, get_vap_ssid(&map->vap_array[i]));
            snprintf(ssid, sizeof(ssid_t), "%s", get_vap_ssid(&map->vap_array[i]));
            break;
        }
    }

    return (found == false) ? -1:0;
}

wifi_hal_capability_t* rdk_wifi_get_hal_capability_map(void)
{
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    return &wifi_mgr->hal_cap;
}

rdk_wifi_vap_map_t *getRdkWifiVap(UINT radioIndex)
{
    if (radioIndex >= getNumberRadios()) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input radioIndex = %d not found, out of range\n", __FUNCTION__, radioIndex);
        return NULL;
    }
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    return &wifi_mgr->radio_config[radioIndex].vaps;
}

//Returns the wifi_vap_info_t, here apIndex starts with 0 i.e., (dmlInstanceNumber-1)
wifi_vap_info_t *getVapInfo(UINT apIndex)
{
    UINT radioIndex = 0;
    UINT vapArrayIndex = 0;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    if (apIndex >= wifi_mgr->hal_cap.wifi_prop.numRadios * MAX_NUM_VAP_PER_RADIO) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input apIndex = %d not found, Out of range\n", __FUNCTION__, apIndex);
        return NULL;
    }

    for (radioIndex = 0; radioIndex < getNumberRadios(); radioIndex++) {
        for (vapArrayIndex = 0; vapArrayIndex < getNumberVAPsPerRadio(radioIndex); vapArrayIndex++) {
            if (apIndex == wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex].vap_index) {
                //wifi_util_dbg_print(WIFI_CTRL, "%s Input apIndex = %d  found at radioIndex = %d vapArrayIndex = %d\n ", __FUNCTION__, apIndex, radioIndex, vapArrayIndex);
                return &wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex];
            } else {
                continue;
            }
        }
    }

    wifi_util_dbg_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input apIndex = %d not found \n", __FUNCTION__, apIndex);
    return NULL;
}
wifi_mld_common_info_t *get_mld_from_vap_info(wifi_vap_info_t *vap)
{
    if (vap == NULL) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input vap is NULL\n", __FUNCTION__);
        return NULL;
    }

    if (vap->vap_mode == wifi_vap_mode_ap) {
        return &vap->u.bss_info.mld_info.common_info;
    } else if (vap->vap_mode == wifi_vap_mode_sta) {
        return &vap->u.sta_info.mld_info.common_info;
    } else {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s: vap_index=%d mode=%d not AP/STA, skip\n",
            __FUNCTION__, vap->vap_index, vap->vap_mode);
        return NULL;
    }
}

wifi_vap_info_t *get_mlo_partner_link_by_link_id(wifi_vap_info_t *vapInfo, UINT link_id)
{
    UINT radioIndex = 0;
    UINT vapArrayIndex = 0;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    if (vapInfo == NULL) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input vapInfo is NULL\n", __FUNCTION__);
        return NULL;
    }
    wifi_mld_common_info_t *input_mld = get_mld_from_vap_info(vapInfo);
    if (input_mld == NULL) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input vapInfo is not MLO capable\n", __FUNCTION__);
        return NULL;
    }

    for (radioIndex = 0; radioIndex < getNumberRadios(); radioIndex++) {
        for (vapArrayIndex = 0; vapArrayIndex < getNumberVAPsPerRadio(radioIndex); vapArrayIndex++) {
            wifi_mld_common_info_t *mld = get_mld_from_vap_info(&wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex]);
            if (mld == NULL) {
                continue;
            }
            if (link_id == mld->mld_link_id && input_mld->mld_id == mld->mld_id) {
                return &wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex];
            } else {
                continue;
            }
        }
    }

    wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input link_id = %d not found \n", __FUNCTION__, link_id);
    return NULL;
}
 

//Returns the rdk_wifi_vap_info_t, here apIndex starts with 0 i.e., (dmlInstanceNumber-1)
rdk_wifi_vap_info_t *getRdkVapInfo(UINT apIndex)
{
    UINT radioIndex = 0;
    UINT vapArrayIndex = 0;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    if (apIndex >= wifi_mgr->hal_cap.wifi_prop.numRadios * MAX_NUM_VAP_PER_RADIO) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input apIndex = %d not found, Out of range\n", __FUNCTION__, apIndex);
        return NULL;
    }

    for (radioIndex = 0; radioIndex < getNumberRadios(); radioIndex++) {
        for (vapArrayIndex = 0; vapArrayIndex < getNumberVAPsPerRadio(radioIndex); vapArrayIndex++) {
            if (apIndex == wifi_mgr->radio_config[radioIndex].vaps.rdk_vap_array[vapArrayIndex].vap_index) {
                wifi_util_dbg_print(WIFI_CTRL, "%s Input apIndex = %d  found at radioIndex = %d vapArrayIndex = %d\n ", __FUNCTION__, apIndex, radioIndex, vapArrayIndex);
                return &wifi_mgr->radio_config[radioIndex].vaps.rdk_vap_array[vapArrayIndex];
            } else {
                continue;
            }
        }
    }

    wifi_util_dbg_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input apIndex = %d not found \n", __FUNCTION__, apIndex);
    return NULL;
}

//Returns the wifi_radio_capabilities_t, here radioIndex starts with 0 i.e., (dmlInstanceNumber-1)
wifi_radio_capabilities_t *getRadioCapability(UINT radioIndex)
{
    wifi_hal_capability_t *wifi_hal_cap_obj = rdk_wifi_get_hal_capability_map();
    if (radioIndex >= getNumberRadios()) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input radioIndex = %d not found, out of range\n", __FUNCTION__, radioIndex);
        return NULL;
    }


    return &wifi_hal_cap_obj->wifi_prop.radiocap[radioIndex];
}

//Returns the wifi_radio_operationParam_t, here radioIndex starts with 0 i.e., (dmlInstanceNumber-1)
wifi_radio_operationParam_t *getRadioOperationParam(UINT radioIndex)
{
    if (radioIndex >= getNumberRadios()) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR, %s Input radioIndex = %d not found, out of range\n", __FUNCTION__, radioIndex);
        return NULL;
    }
    //TODO: dbg log flood
    //wifi_util_dbg_print(WIFI_CTRL, "%s Input radioIndex = %d\n", __FUNCTION__, radioIndex);

    return get_wifidb_radio_map(radioIndex);
}

//Get the wlanIndex from the Interface name
int rdkGetIndexFromName(char *pIfaceName, UINT *pWlanIndex)
{
    UINT radioIndex = 0;
    UINT vapArrayIndex = 0;

    if (!pIfaceName || !pWlanIndex) {
        wifi_util_error_print(WIFI_CTRL,"RDK_LOG_ERROR,WIFI %s : pIfaceName (or) pWlanIndex is NULL \n",__FUNCTION__);
        return RETURN_ERR;
    }
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    for (radioIndex = 0; radioIndex < getNumberRadios(); radioIndex++) {
        for (vapArrayIndex = 0; vapArrayIndex < getNumberVAPsPerRadio(radioIndex); vapArrayIndex++) {
            if (strncmp(pIfaceName, wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex].vap_name, strlen(pIfaceName)) == 0) {
                *pWlanIndex = wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex].vap_index;
                wifi_util_dbg_print(WIFI_CTRL, "%s pIfaceName : %s wlanIndex : %d\n", __FUNCTION__, pIfaceName, *pWlanIndex);
                return RETURN_OK;
            } else {
                continue;
            }
        }
    }

    wifi_util_dbg_print(WIFI_CTRL,"RDK_LOG_ERROR,WIFI %s : pIfaceName : %s is not found\n",__FUNCTION__, pIfaceName);
    return RETURN_ERR;
}

UINT getRadioIndexFromAp(UINT apIndex)
{
    wifi_vap_info_t * vapInfo = getVapInfo(apIndex);
    if (vapInfo != NULL) {
        return vapInfo->radio_index;
    } else {
        wifi_util_error_print(WIFI_CTRL,"getRadioIndexFromAp not recognised!!!\n"); //should never happen
        return 0;
    }
}

UINT getPrivateApFromRadioIndex(UINT radioIndex)
{
    UINT apIndex;
    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++) {
        apIndex = VAP_INDEX(mgr->hal_cap, index);
        if((strncmp((CHAR *)getVAPName(apIndex), "private_ssid", strlen("private_ssid")) == 0) &&
               getRadioIndexFromAp(apIndex) == radioIndex ) {
            return apIndex;
        }
    }
    wifi_util_dbg_print(WIFI_CTRL,"getPrivateApFromRadioIndex not recognised for radioIndex %u!!!\n", radioIndex);
    return 0;
}

UINT getApFromRadioIndex(UINT radioIndex, char* vap_prefix)
{
    UINT apIndex;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    if (vap_prefix == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d vap_prefix is NULL \n", __FUNCTION__,__LINE__);
        return 0;
    }
    for (UINT index = 0; index < getTotalNumberVAPs(); index++) {
        apIndex = VAP_INDEX(mgr->hal_cap, index);
        if((strncmp((CHAR *)getVAPName(apIndex), vap_prefix, strlen(vap_prefix)) == 0) &&
               getRadioIndexFromAp(apIndex) == radioIndex ) {
            return apIndex;
        }
    }
    wifi_util_dbg_print(WIFI_CTRL,"getApFromRadioIndex not recognised for radioIndex %u!!!\n", radioIndex);
    return 0;
}

int getRepurposeTargetVapIndex(void)
{
    return convert_vap_name_to_index(&(get_wifimgr_obj())->hal_cap.wifi_prop,
        VAP_PREFIX_HOTSPOT_SECURE "_2g");
}

bool isVapRepurposeTarget(unsigned int vap_index)
{
    int target = getRepurposeTargetVapIndex();

    return (target >= 0) && (vap_index == (unsigned int)target);
}

bool isVapRepurposed(unsigned int vap_index)
{
    wifi_vap_info_t *vap;

    if (!isVapRepurposeTarget(vap_index)) {
        return false;
    }
    vap = get_wifidb_vap_parameters(vap_index);
    return (vap != NULL) &&
        (strcmp(vap->repurposed_vap_name, WIFI_REPURPOSED_PRIVATE_2G_NAME) == 0);
}

bool isVapPrivateNetwork(unsigned int vap_index)
{
    return isVapPrivate(vap_index) || isVapRepurposed(vap_index);
}

BOOL isVapPrivate(UINT apIndex)
{
    return is_vap_private(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapXhs(UINT apIndex)
{
    return is_vap_xhs(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapHotspot(UINT apIndex)
{
    return is_vap_hotspot(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapLnf(UINT apIndex)
{
    return is_vap_lnf(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapLnfPsk(UINT apIndex)
{
    return is_vap_lnf_psk(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapMesh(UINT apIndex)
{
    return is_vap_mesh(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapHotspotSecure(UINT apIndex)
{
    return is_vap_hotspot_secure(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapHotspotOpen(UINT apIndex)
{
    return is_vap_hotspot_open(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapHotspotSecure5g(UINT apIndex)
{
    return is_vap_hotspot_secure_5g(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapHotspotSecure6g(UINT apIndex)
{
    return is_vap_hotspot_secure_6g(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapHotspotOpen5g(UINT apIndex)
{
    return is_vap_hotspot_open_5g(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapHotspotOpen6g(UINT apIndex)
{
    return is_vap_hotspot_open_6g(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}


BOOL isVapLnfSecure(UINT apIndex)
{
    return is_vap_lnf_radius(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapSTAMesh(UINT apIndex)
{
    return is_vap_mesh_sta(&(get_wifimgr_obj())->hal_cap.wifi_prop, apIndex);
}

BOOL isVapMeshBackhaul(UINT apIndex)
{
    if (strncmp((CHAR *)getVAPName(apIndex), "mesh_backhaul", strlen("mesh_backhaul")) == 0) {
        return TRUE;
    }
    return FALSE;
}

UINT getNumberRadios()
{
    return get_number_of_radios(&(get_wifimgr_obj())->hal_cap.wifi_prop);
}

UINT getMaxNumberVAPsPerRadio(UINT radioIndex)
{
    wifi_hal_capability_t *wifi_hal_cap_obj = rdk_wifi_get_hal_capability_map();
    return wifi_hal_cap_obj->wifi_prop.radiocap[radioIndex].maxNumberVAPs;
}

UINT getNumberVAPsPerRadio(UINT radioIndex)
{
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    return wifi_mgr->radio_config[radioIndex].vaps.num_vaps;
}

#if defined(CONFIG_IEEE80211BE)
#if !defined(CONFIG_GENERIC_MLO)
static int set_mlo_rfc_task(void *arg)
{
    mlo_rfc_status_params_t *mlo_rfc_status = (mlo_rfc_status_params_t *)arg;
    bool all_params_updated = true;
    static const char *notify_params[MLO_RFC_NOTIFY_PARAM_COUNT] = {
        WIFI_NETWORKDEVICESSTATUS_MLORFCENABLE, WIFI_INTERFACEDEVICESWIFI_MLORFCENABLE
    };

    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    if (wifi_mgr == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to get wifi_mgr object\n", __FUNCTION__,
            __LINE__);
        return TIMER_TASK_COMPLETE;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Entering\n", __FUNCTION__, __LINE__);

    for (int i = 0; i < MLO_RFC_NOTIFY_PARAM_COUNT; i++) {
        const char *param_name = notify_params[i];

        if (mlo_rfc_status->param_notify_status[i] == false) {
            if (set_bus_bool_param(&wifi_mgr->ctrl.handle, param_name,
                    mlo_rfc_status->last_mlo_rfc_enable) != RETURN_OK) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to update %s\n", __FUNCTION__,
                    __LINE__, param_name);
                all_params_updated = false;
            } else {
                mlo_rfc_status->param_notify_status[i] = true;
                wifi_util_info_print(WIFI_CTRL, "%s:%d: Parameter %s updated to %s\n", __FUNCTION__,
                    __LINE__, param_name, mlo_rfc_status->last_mlo_rfc_enable ? "true" : "false");
            }
        }
    }

    if (all_params_updated) {
        mlo_rfc_status->last_mlo_rfc_enable_notify_status_pending = false;
        return TIMER_TASK_COMPLETE;
    }

    if (scheduler_add_timer_task(wifi_mgr->ctrl.sched, FALSE,
            &mlo_rfc_status->last_mlo_rfc_notify_task_id, set_mlo_rfc_task, mlo_rfc_status, 1000, 1,
            FALSE) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to reschedule timer task\n", __FUNCTION__,
            __LINE__);
        mlo_rfc_status->last_mlo_rfc_enable_notify_status_pending = false;
    }

    return TIMER_TASK_COMPLETE;
}
/**
 * Update the MLO RFC enable status based on the current VAP configurations.
 * This function checks all radios and their VAPs to determine if any VAP has a
 * valid MLD ID and updates the corresponding MLO RFC enable status IF there was
 * a RFC status difference from previously recorded.
 * @param init - true when it is being called from the bootup path,
 *               false when it is being called from the vap config update path
 */
void update_mlo_rfc_enable(bool init)
{
    static mlo_rfc_status_params_t mlo_rfc_status = { 0 };
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    bool mlo_rfc_enable = false;
    bool state_changed = false;
    unsigned int i, j;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Entering\n", __FUNCTION__, __LINE__);

    if (wifi_mgr == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to get wifi_mgr object\n", __FUNCTION__,
            __LINE__);
        return;
    }

    /* PODs do not expose the gateway MLO reporting parameters. */
    if (is_devtype_pod()) {
        return;
    }

    for (i = 0; i < getNumberRadios(); i++) {
        for (j = 0; j < getNumberVAPsPerRadio(i); j++) {
            wifi_vap_info_t *vap = &wifi_mgr->radio_config[i].vaps.vap_map.vap_array[j];

            if (isVapSTAMesh(vap->vap_index)) {
                continue;
            }

            if (vap->u.bss_info.mld_info.common_info.mld_id < MLD_UNIT_COUNT) {
                mlo_rfc_enable = true;
                break;
            }
        }
        if (mlo_rfc_enable) {
            break;
        }
    }

    state_changed = (mlo_rfc_enable != mlo_rfc_status.last_mlo_rfc_enable);
    if (state_changed) {
        mlo_rfc_status.last_mlo_rfc_enable = mlo_rfc_enable;
    }

    if (init || state_changed) {
        if (mlo_rfc_status.last_mlo_rfc_enable_notify_status_pending) {
            if (scheduler_cancel_timer_task(wifi_mgr->ctrl.sched,
                    mlo_rfc_status.last_mlo_rfc_notify_task_id) != RETURN_OK) {
                wifi_util_error_print(WIFI_CTRL,
                    "%s:%d: Failed to cancel previous MLO RFC notify task\n", __FUNCTION__,
                    __LINE__);
                mlo_rfc_status.last_mlo_rfc_enable_notify_status_pending = false;
                // best-effort - proceed with the update
            }
        }

        memset(&mlo_rfc_status.param_notify_status, 0, sizeof(mlo_rfc_status.param_notify_status));
        mlo_rfc_status.last_mlo_rfc_enable_notify_status_pending = true;

        if (scheduler_add_timer_task(wifi_mgr->ctrl.sched, FALSE,
                &mlo_rfc_status.last_mlo_rfc_notify_task_id, set_mlo_rfc_task, &mlo_rfc_status,
                1000, 1, FALSE) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to schedule timer task for MLO RFC\n",
                __FUNCTION__, __LINE__);
            mlo_rfc_status.last_mlo_rfc_enable_notify_status_pending = false;
        }
    }
}
#endif /* !CONFIG_GENERIC_MLO */

/* A radio is MLO-capable only if it is enabled, not in EcoPowerDown, and running 802.11be. */
static bool is_radio_mlo_capable(unsigned int radio_index)
{
    wifi_radio_operationParam_t *radio_param = getRadioOperationParam(radio_index);

    if (radio_param == NULL) {
        return false;
    }
    return radio_param->enable && !radio_param->EcoPowerDown &&
        (radio_param->variant & WIFI_80211_VARIANT_BE);
}

static bool is_mlo_wpa3_personal(wifi_security_modes_t mode)
{
    return (mode == wifi_security_mode_wpa3_personal ||
            mode == wifi_security_mode_wpa3_transition ||
            mode == wifi_security_mode_wpa3_compatibility);
}

static bool is_mlo_security_mode_compatible(wifi_security_modes_t mode_a,
    wifi_security_modes_t mode_b)
{
    if (mode_a == mode_b) {
        return true;
    }

    if (is_mlo_wpa3_personal(mode_a) && is_mlo_wpa3_personal(mode_b)) {
        return true;
    }

    return false;
}

/* Check if VAP's SSID, password, and security mode match the main link. */
bool is_mlo_config_matching(wifi_vap_info_t *main_vap, wifi_vap_info_t *vap,
    wifi_dbg_type_t log_type)
{
    bool result = true;
    /* Compare SSID */
    if (strncmp(main_vap->u.bss_info.ssid, vap->u.bss_info.ssid, sizeof(ssid_t)) != 0) {
        wifi_util_info_print(log_type,
            "%s:%d: vap_index=%d MLO config mismatch with main link vap_index=%d: "
            "SSID '%s' != '%s'\n",
            __func__, __LINE__, vap->vap_index, main_vap->vap_index,
            vap->u.bss_info.ssid, main_vap->u.bss_info.ssid);
        result = false;
    }

    /* Compare Security Mode — WPA3 variants are MLO-compatible across bands */
    if (!is_mlo_security_mode_compatible(main_vap->u.bss_info.security.mode,
            vap->u.bss_info.security.mode)) {
        wifi_util_info_print(log_type,
            "%s:%d: vap_index=%d MLO config mismatch with main link vap_index=%d: "
            "security mode %d != %d\n",
            __func__, __LINE__, vap->vap_index, main_vap->vap_index, vap->u.bss_info.security.mode,
            main_vap->u.bss_info.security.mode);
        result = false;
    }

    /* Compare Password/Key */
    if (!security_mode_support_radius(main_vap->u.bss_info.security.mode) &&
        !security_mode_support_radius(vap->u.bss_info.security.mode) &&
        (strncmp(main_vap->u.bss_info.security.u.key.key, vap->u.bss_info.security.u.key.key,
             sizeof(main_vap->u.bss_info.security.u.key.key)) != 0)) {
        wifi_util_info_print(log_type,
            "%s:%d: vap_index=%d MLO config mismatch with main link vap_index=%d: "
            "password/key does not match\n",
            __func__, __LINE__, vap->vap_index, main_vap->vap_index);
        result = false;
    }

    return result;
}

/*Comment why enforcing AES-GCMP256: if mlo is enabled and security is set to
  WPA3-Personal, WPA3-Transition, WPA3-Compatability AES-GCMP256 is required */
static void mlo_check_modify_security_encr(wifi_vap_info_t *vap, wifi_dbg_type_t log_type)
{
    if ((is_mlo_wpa3_personal(vap->u.bss_info.security.mode) ||
            vap->u.bss_info.security.mode == wifi_security_mode_wpa3_enterprise) &&
        vap->u.bss_info.security.encr < wifi_encryption_aes_gcmp256) {
        wifi_util_info_print(log_type,
            "%s:%d: vap_index=%d MLO config mismatch: encryption type %d,"
            " setting encr type to AES-GCMP256\n",
            __func__, __LINE__, vap->vap_index, vap->u.bss_info.security.encr);

        vap->u.bss_info.security.encr = wifi_encryption_aes_gcmp256;
    }
}

static wifi_vap_info_t *webconfig_find_vap_by_name(webconfig_subdoc_decoded_data_t *data, char *vap_name)
{
    unsigned int j, k;

    for (j = 0; j < getNumberRadios(); j++) {
        for (k = 0; k < getNumberVAPsPerRadio(j); k++) {
            if (strcmp(data->radios[j].vaps.vap_map.vap_array[k].vap_name, vap_name) == 0) {
                return &data->radios[j].vaps.vap_map.vap_array[k];
            }
        }
    }
    return NULL;
}

typedef struct {
    wifi_mld_common_info_t *mld_conf;
    wifi_vap_info_t        *vap_info;
    bool                   is_compatible;
} mld_group_entry_t;

/**
 * get_radio_private_mld_link_id - Return the authoritative MLD link id for a radio.
 *
 * MLD_Link_ID is a per-radio configuration whose authoritative value lives on the
 * private VAP; every other VAP on the radio inherits it. Resolve the private VAP's
 * mld_link_id for the given radio, honoring the webconfig target data when present and
 * falling back to the mgr cache otherwise.
 *
 * @return The private VAP's mld_link_id, or UNDEFINED_MLD_LINK_ID when no private VAP exists.
 */
#ifndef CONFIG_GENERIC_MLO
static unsigned int get_radio_private_mld_link_id(wifi_vap_info_map_t *mgr_vap_map,
    webconfig_subdoc_decoded_data_t *data, char **vap_names, unsigned int vap_names_size)
{
    unsigned int vap_idx, name_idx;

    for (vap_idx = 0; vap_idx < mgr_vap_map->num_vaps; vap_idx++) {
        wifi_vap_info_t *mgr_vap = &mgr_vap_map->vap_array[vap_idx];
        wifi_vap_info_t *target_vap = mgr_vap;

        if (!isVapPrivate(mgr_vap->vap_index)) {
            continue;
        }

        if (data != NULL) {
            for (name_idx = 0; name_idx < vap_names_size; name_idx++) {
                if (strcmp(vap_names[name_idx], mgr_vap->vap_name) == 0) {
                    wifi_vap_info_t *wc_vap = webconfig_find_vap_by_name(data, mgr_vap->vap_name);
                    if (wc_vap != NULL) {
                        target_vap = wc_vap;
                    }
                    break;
                }
            }
        }

        return target_vap->u.bss_info.mld_info.common_info.mld_link_id;
    }

    return UNDEFINED_MLD_LINK_ID;
}
#endif

/**
 * log_mld_group_enabled - Emit a single-line summary of an enabled MLD group.
 *
 * @param entries          Group candidates
 * @param total_candidates Number of valid entries in the array
 * @param compatible_count Number of compatible links in the group
 * @param mld_id           MLD unit of the group
 * @param mlo_mac          MLD address of the group
 * @param log_type         Log module (WIFI_MGR, WIFI_DB, etc.)
 */
static void log_mld_group_enabled(const mld_group_entry_t *entries, unsigned int total_candidates,
    unsigned int compatible_count, const unsigned int mld_id, mac_address_t mlo_mac,
    wifi_dbg_type_t log_type)
{
    char out_buf[256] = { 0 };
    char *buf_ptr = out_buf;
    size_t buf_remain_len = sizeof(out_buf);
    bool first = true;
    mac_addr_str_t mac_str = { 0 };
    wifi_mgr_t *wifi_mgr = NULL;
    unsigned int j = 0;
    int err = 0;

    wifi_mgr = get_wifimgr_obj();
    to_mac_str(mlo_mac, mac_str);

    if (wifi_mgr == NULL) {
        wifi_util_error_print(log_type, "%s:%d: Failed to get wifi manager object\n", __func__,
            __LINE__);
    }

    err = append_snprintf(&buf_ptr, &buf_remain_len, "MLO enabled MLDUnit: %u nLinks: %u [", mld_id,
        compatible_count);
    if (err < 0) {
        wifi_util_error_print(log_type,
            "%s:%d: Failed to append MLO group info to buffer, err: %d\n", __func__, __LINE__, err);
    }

    for (j = 0; j < total_candidates; j++) {
        const mld_group_entry_t *entry = &entries[j];
        wifi_interface_name_t *if_name = NULL;

        if (!entry->is_compatible) {
            continue;
        }

        if (wifi_mgr != NULL) {
            if_name = get_interface_name_for_vap_index(entry->vap_info->vap_index,
                &wifi_mgr->hal_cap.wifi_prop);
            if (if_name == NULL) {
                wifi_util_error_print(log_type,
                    "%s:%d: Interface name not found for vap_index=%d\n", __func__, __LINE__,
                    entry->vap_info->vap_index);
            }
        }

        err = append_snprintf(&buf_ptr, &buf_remain_len, "%slink %u (%s)", first ? "" : ", ",
            entry->mld_conf->mld_link_id, if_name != NULL ? (char *)*if_name : "N/A");
        if (err < 0) {
            wifi_util_error_print(log_type,
                "%s:%d: Failed to append MLO link info to buffer, err: %d\n", __func__, __LINE__,
                err);
        }
        first = false;
    }

    err = append_snprintf(&buf_ptr, &buf_remain_len, "] MLDAddr: %s", mac_str);
    if (err < 0) {
        wifi_util_error_print(log_type,
            "%s:%d: Failed to append MLO group address to buffer, err: %d\n", __func__, __LINE__,
            err);
    }

    wifi_util_info_print(log_type, "%s:%d: %s\n", __func__, __LINE__, out_buf);
}

/**
 * update_mld_groups - Common MLO group validation and propagation.
 *
 * Iterates all MLD units (0..MLD_UNIT_COUNT-1). For each unit, walks all
 * radios/VAPs in the mgr cache:
 *   - If data != NULL (webconfig path): only processes VAPs in vap_names[],
 *     modifies the vap_info from webconfig decoded data.
 *   - If data == NULL (DB/init path): processes all VAPs, modifies mgr cache directly.
 *   - Seeds mld_addr from mgr cache BSSID (first pass only)
 *   - Disables MLD, validates bounds, collects candidates
 *   - Tags compatible entries via is_mlo_config_matching()
 *   - Validates group (>= MIN_MLO_GROUP_SIZE, main link, non-zero MAC)
 *   - Propagates shared MLD address to compatible entries
 *
 * @param data           Webconfig decoded data (NULL for DB/init path)
 * @param vap_names      Array of VAP names to filter (ignored if data == NULL)
 * @param vap_names_size Number of entries in vap_names (ignored if data == NULL)
 * @param log_type       Log module (WIFI_MGR, WIFI_DB, etc.)
 */
void update_mld_groups(webconfig_subdoc_decoded_data_t *data, char **vap_names,
    unsigned int vap_names_size, wifi_dbg_type_t log_type)
{
#ifndef CONFIG_GENERIC_MLO
    const mac_address_t zero_mac = { 0 };
#endif
    mac_address_t mlo_mac = { 0 };
    unsigned int i;

    for (i = 0; i < MLD_UNIT_COUNT; i++) {
        unsigned int total_candidates = 0;
        unsigned int compatible_count = 0;
        unsigned int r_idx, k;
        wifi_vap_info_t *main_link_vap = NULL;
        mld_group_entry_t entries[MAX_NUM_RADIOS];

        memset(entries, 0, sizeof(entries));
        memset(mlo_mac, 0, sizeof(mac_address_t));

        /* --- STEP 1: Seed MLD Address and Collect Candidates for this unit --- */
        for (r_idx = 0; r_idx < getNumberRadios(); r_idx++) {
            wifi_vap_info_map_t *mgr_vap_map = get_wifidb_vap_map(r_idx);
#ifndef CONFIG_GENERIC_MLO
            unsigned int radio_mld_link_id = UNDEFINED_MLD_LINK_ID;
#endif
            if (mgr_vap_map == NULL) {
                continue;
            }
#ifndef CONFIG_GENERIC_MLO
            radio_mld_link_id = get_radio_private_mld_link_id(mgr_vap_map, data, vap_names,
                vap_names_size);
#endif
            for (k = 0; k < mgr_vap_map->num_vaps; k++) {
                wifi_vap_info_t *mgr_vap = &mgr_vap_map->vap_array[k];
                wifi_vap_info_t *target_vap = NULL;
                wifi_mld_common_info_t *mld_conf = NULL;

                if (isVapSTAMesh(mgr_vap->vap_index)) {
                    continue;
                }

                /* Determine target vap_info to modify */
                if (data != NULL) {
                    /* Webconfig path: only process VAPs in vap_names list */
                    unsigned int n;
                    for (n = 0; n < vap_names_size; n++) {
                        if (strcmp(vap_names[n], mgr_vap->vap_name) == 0) {
                            target_vap = webconfig_find_vap_by_name(data, mgr_vap->vap_name);
                            break;
                        }
                    }
                } else {
                    /* DB/init path: modify mgr cache directly */
                    target_vap = mgr_vap;
                }

                if (target_vap == NULL) {
                    continue;
                }

                mld_conf = &target_vap->u.bss_info.mld_info.common_info;

                /* MLD link id is a per-radio setting; take the authoritative value from
                 * the private VAP and apply it to every VAP on this radio. */
#ifndef CONFIG_GENERIC_MLO
                if (mld_conf->mld_link_id != radio_mld_link_id) {
                    wifi_util_dbg_print(log_type,
                        "%s:%d: vap_index=%d mld_link_id=%u overridden by private VAP value %u\n",
                        __func__, __LINE__, mgr_vap->vap_index, mld_conf->mld_link_id,
                        radio_mld_link_id);
                    mld_conf->mld_link_id = radio_mld_link_id;
                }
#endif // CONFIG_GENERIC_MLO
                /* Seed mld_addr and disable MLD on first pass only.
                 * Subsequent group iterations must not overwrite values
                 * already propagated by an earlier group.*/
                if (i == 0) {
                    memcpy(mld_conf->mld_addr, mgr_vap->u.bss_info.bssid, sizeof(mac_address_t));
                    mld_conf->mld_enable = false;
                }

                /* Skip disabled VAPs */
                if (target_vap->u.bss_info.enabled == false) {
                    continue;
                }

                /* Validate MLD configuration bounds */
                if (mld_conf->mld_id >= MLD_UNIT_COUNT) {
                    continue;
                }

#ifndef CONFIG_GENERIC_MLO
                if (mld_conf->mld_link_id >= MAX_NUM_MLD_LINKS) {
                    continue;
                }
#endif // CONFIG_GENERIC_MLO

                /* Only collect VAPs belonging to the current MLD unit */
                if (mld_conf->mld_id != i) {
                    continue;
                }

                /* Radio must be enabled and in 802.11be mode for MLO VAP */
                if (is_radio_mlo_capable(mgr_vap->radio_index) == false) {
                    wifi_util_info_print(log_type,
                        "%s:%d: vap_index=%d excluded from MLO unit %d "
                        "(radio %u not enabled/EDPD/BE)\n",
                        __func__, __LINE__, mgr_vap->vap_index, i, mgr_vap->radio_index);
                    continue;
                }

                /* Main link (link_id == 0) provides the shared MLD MAC address
                 * For generic MLO, the main link concept does not apply as in Broadcom
                 * and on compatibility check level, it does not matter which link it actually is */
#ifndef CONFIG_GENERIC_MLO
                if (mld_conf->mld_link_id == 0) {
                    main_link_vap = target_vap;
                    if (get_default_mld_address(main_link_vap->vap_index, mlo_mac) != RETURN_OK) {
                        wifi_util_error_print(log_type, "%s:%d: platform mld address fetch failed for vap_index=%d\n",
                            __func__, __LINE__, main_link_vap->vap_index);
                    }
                }
#endif // CONFIG_GENERIC_MLO

                /* Store candidate */
                if (total_candidates < MAX_NUM_RADIOS) {
                    entries[total_candidates].mld_conf = mld_conf;
                    entries[total_candidates].vap_info = target_vap;
                    entries[total_candidates].is_compatible = false;
                    total_candidates++;
                }
            }
        }

#ifndef CONFIG_GENERIC_MLO
        /* --- STEP 2: Tag Entries as Compatible with the Main Link --- */
        if (main_link_vap != NULL) {
            unsigned int j;
            for (j = 0; j < total_candidates; j++) {
                mld_group_entry_t *entry = &entries[j];

                if (entry->vap_info == main_link_vap ||
                    is_mlo_config_matching(main_link_vap, entry->vap_info, log_type)) {
                    entry->is_compatible = true;
                    compatible_count++;
                } else {
                    wifi_util_info_print(log_type,
                        "%s:%d: vap_index=%d excluded from MLO group %d\n",
                        __func__, __LINE__, entry->vap_info->vap_index, i);
                }
            }
        }

        /* --- STEP 3: Validate Group and Propagate Shared MLD Address --- */
        if (compatible_count < MIN_MLO_GROUP_SIZE || main_link_vap == NULL ||
                memcmp(mlo_mac, zero_mac, sizeof(mac_address_t)) == 0) {
            if (total_candidates > 0) {
                wifi_util_info_print(log_type,
                    "%s:%d: MLO group %d disabled (compatible_count=%u, main_link=%s)\n", __func__,
                    __LINE__, i, compatible_count, main_link_vap ? "Found" : "Missing");
            }
            continue;
        }
#else
        /* --- STEP 2a: Find first matching set of compatible VAPs for Generic MLO --- */
        // Target for this is to find group a first matching set of compatible VAPs for creating MLD
        // Since no authoritative "main link" concept exists here, we attempt to find first
        // subset of compatible VAPs to create a group with.
        // After finding it, we "select" one of VAPs to pretend to be a "main link"
        // for further checks and compatibility tagging.
        unsigned int j, it;
        for (j = 0; j < total_candidates; j++) {
            unsigned int compat_counter = 1;
            mld_group_entry_t *candidate = &entries[j];
            for (it = 0; it < total_candidates; it++) {
                mld_group_entry_t *affiliate = &entries[it];
                if (affiliate == candidate) {
                    continue;
                }

                if (is_mlo_config_matching(candidate->vap_info, affiliate->vap_info, log_type)) {
                    ++compat_counter;
                    if (main_link_vap == NULL) {
                        main_link_vap = candidate->vap_info;
                        candidate->is_compatible = true;
                    }
                    affiliate->is_compatible = true;
                }
            }

            if (compat_counter >= MIN_MLO_GROUP_SIZE) {
                main_link_vap = candidate->vap_info;
                compatible_count = compat_counter;
                break;
            }
        }

        /* --- STEP 2b: Validate Group --- */
        if (compatible_count < MIN_MLO_GROUP_SIZE) {
            if (total_candidates > 0) {
                wifi_util_info_print(log_type,
                    "%s:%d: MLO group %d disabled (compatible_count=%u, main_link=%s)\n", __func__,
                    __LINE__, i, compatible_count, main_link_vap ? "Found" : "Missing");
            }
            continue;
        }

        /* --- STEP 3: Emit compatibility warnings --- */
        for (j = 0; j < total_candidates; j++) {
            mld_group_entry_t *entry = &entries[j];
            if (entry->is_compatible == false) {
                wifi_util_info_print(log_type, "%s:%d: vap_index=%d excluded from MLO group %d\n",
                    __func__, __LINE__, entry->vap_info->vap_index, i);
            }
        }

#endif // CONFIG_GENERIC_MLO

        {
            unsigned int j;
            for (j = 0; j < total_candidates; j++) {
                mld_group_entry_t *entry = &entries[j];

                if (!entry->is_compatible) {
                    continue;
                }

                mlo_check_modify_security_encr(entry->vap_info, log_type);
                entry->mld_conf->mld_enable = true;
#ifndef CONFIG_GENERIC_MLO
                memcpy(entry->mld_conf->mld_addr, mlo_mac, sizeof(mac_address_t));
#endif
            }
        }

        log_mld_group_enabled(entries, total_candidates, compatible_count, i, mlo_mac, log_type);
    }
}

#endif /* CONFIG_IEEE80211BE */

void get_subdoc_name_from_vap_index(uint8_t vap_index, int* subdoc)
{
    if (isVapPrivate(vap_index)) {
        *subdoc = PRIVATE;
        return;
    } else if (isVapHotspot(vap_index) || isVapHotspotSecure(vap_index)) {
        *subdoc = HOTSPOT;
        return;
    } else if (isVapXhs(vap_index)) {
        *subdoc = HOME;
        return;
    } else if (isVapSTAMesh(vap_index)) {
        *subdoc = MESH_STA;
        return;
    } else if (isVapMeshBackhaul(vap_index)) {
        *subdoc = MESH_BACKHAUL;
        return;
    } else if (isVapMesh(vap_index)) {
        *subdoc = MESH;
        return;
    } else if (isVapLnf(vap_index)) {
        *subdoc = LNF;
        return;
    } else {
        *subdoc = MESH_STA;
        return;
    }
}

void get_subdoc_type_name_from_ap_index(uint8_t vap_index, int *subdoc)
{
    UINT radio_index = getRadioIndexFromAp(vap_index);
    wifi_radio_operationParam_t *radioOperation = getRadioOperationParam(radio_index);
    if (radioOperation == NULL) {
        wifi_util_error_print(WIFI_CTRL,
            "%s : failed to getRadioOperationParam for radio index %d\n", __FUNCTION__,
            radio_index);
        return;
    }

    switch (radioOperation->band) {
    case WIFI_FREQUENCY_2_4_BAND:
        *subdoc = webconfig_subdoc_type_vap_24G;
        break;
    case WIFI_FREQUENCY_5_BAND:
    case WIFI_FREQUENCY_5L_BAND:
    case WIFI_FREQUENCY_5H_BAND:
        *subdoc = webconfig_subdoc_type_vap_5G;
        break;
    case WIFI_FREQUENCY_6_BAND:
        *subdoc = webconfig_subdoc_type_vap_6G;
        break;
    default:
        *subdoc = webconfig_subdoc_type_unknown;
        break;
    }
}

//Returns total number of Configured vaps for all radios
UINT getTotalNumberVAPs()
{
    UINT numRadios = getNumberRadios();
    static UINT numVAPs = 0;
    UINT radioCount = 0;
    if (numVAPs == 0) {
        for (radioCount = 0; radioCount < numRadios; radioCount++)
            numVAPs += getNumberVAPsPerRadio(radioCount);
    }

    return numVAPs;
}

CHAR* getVAPName(UINT apIndex)
{
    UINT radioIndex = 0;
    UINT vapArrayIndex = 0;
    char *unused = "unused";
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    for (radioIndex = 0; radioIndex < getNumberRadios(); radioIndex++) {
        for (vapArrayIndex = 0; vapArrayIndex < getNumberVAPsPerRadio(radioIndex); vapArrayIndex++) {
            if (apIndex == wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex].vap_index) {
                //wifi_util_dbg_print(WIFI_CTRL, "%s Input apIndex = %d  found at radioIndex = %d vapArrayIndex = %d\n ", __FUNCTION__, apIndex, radioIndex, vapArrayIndex);
                if (strlen((CHAR *)wifi_mgr->radio_config[radioIndex].vaps.rdk_vap_array[vapArrayIndex].vap_name) != 0) {
                    return (CHAR *)wifi_mgr->radio_config[radioIndex].vaps.rdk_vap_array[vapArrayIndex].vap_name;
                } else {
                    return unused;
                }
            } else {
                continue;
            }
        }
    }
    return unused;
}

int getVAPIndexFromName(CHAR *vapName, UINT *apIndex)
{
    if (vapName == NULL || apIndex == NULL) {
        return RETURN_ERR;
    }
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    for (UINT radioIndex = 0; radioIndex < getNumberRadios(); radioIndex++) {
        for (UINT vapArrayIndex = 0; vapArrayIndex < getNumberVAPsPerRadio(radioIndex); vapArrayIndex++) {
            if (!strncmp (vapName, (CHAR *)wifi_mgr->radio_config[radioIndex].vaps.rdk_vap_array[vapArrayIndex].vap_name, \
                    strlen((CHAR *)wifi_mgr->radio_config[radioIndex].vaps.rdk_vap_array[vapArrayIndex].vap_name) + 1)) {
                *apIndex = wifi_mgr->radio_config[radioIndex].vaps.vap_map.vap_array[vapArrayIndex].vap_index;
                return RETURN_OK;
            }
        }
    }
    return RETURN_ERR;
}

int getVAPArrayIndexFromVAPIndex(unsigned int apIndex, unsigned int *vap_array_index)
{
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    VAP_ARRAY_INDEX(*vap_array_index, wifi_mgr->hal_cap, apIndex);
    return RETURN_OK;
}

char* convert_radio_index_to_band_str_g(UINT radioIndex)
{
    wifi_radio_operationParam_t* radioOperation = getRadioOperationParam(radioIndex);
    if (radioOperation == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s : failed to getRadioOperationParam with radio index \n", __FUNCTION__);
        return NULL;
    }
    switch (radioOperation->band) {
        case WIFI_FREQUENCY_2_4_BAND:
            return NAME_FREQUENCY_2_4_G;
        case WIFI_FREQUENCY_5_BAND:
            return NAME_FREQUENCY_5_G;
        case WIFI_FREQUENCY_5L_BAND:
            return NAME_FREQUENCY_5L_G;
        case WIFI_FREQUENCY_5H_BAND:
            return NAME_FREQUENCY_5H_G;
        case WIFI_FREQUENCY_6_BAND:
            return NAME_FREQUENCY_6_G;
        default:
            break;
    }
    return NULL;
}

char *convert_radio_index_to_band_str(UINT radioIndex)
{
    wifi_radio_operationParam_t* radioOperation = getRadioOperationParam(radioIndex);
    if (radioOperation == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s : failed to getRadioOperationParam with radio index \n", __FUNCTION__);
        return NULL;
    }

    switch (radioOperation->band) {
        case WIFI_FREQUENCY_2_4_BAND:
            return NAME_FREQUENCY_2_4;
        case WIFI_FREQUENCY_5_BAND:
            return NAME_FREQUENCY_5;
        case WIFI_FREQUENCY_5L_BAND:
            return NAME_FREQUENCY_5L;
        case WIFI_FREQUENCY_5H_BAND:
            return NAME_FREQUENCY_5H;
        case WIFI_FREQUENCY_6_BAND:
            return NAME_FREQUENCY_6;
        default:
            break;
    }

    return NULL;
}

int get_vap_interface_bridge_name(unsigned int vap_index, char *bridge_name)
{
    unsigned char i = 0;
    unsigned char total_num_of_vaps = getTotalNumberVAPs();
    char *l_bridge_name = NULL;
    wifi_hal_capability_t *wifi_hal_cap_obj = rdk_wifi_get_hal_capability_map();

    if ((vap_index >= wifi_hal_cap_obj->wifi_prop.numRadios*MAX_NUM_VAP_PER_RADIO) || (bridge_name == NULL)) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d: Wrong vap_index:%d \n",__func__, __LINE__, vap_index);
        return RETURN_ERR;
    }

    for (i = 0; i < total_num_of_vaps; i++) {
        if (wifi_hal_cap_obj->wifi_prop.interface_map[i].index == vap_index) {
            l_bridge_name = wifi_hal_cap_obj->wifi_prop.interface_map[i].bridge_name;
            break;
        }
    }

    if(l_bridge_name != NULL) {
        strncpy(bridge_name, l_bridge_name, (strlen(l_bridge_name) + 1));
    } else {
        wifi_util_error_print(WIFI_CTRL,"%s:%d: Bridge name not found:%d \n",__func__, __LINE__, vap_index);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

void Hotspot_APIsolation_Set(int apIns)
{
    wifi_front_haul_bss_t *pcfg = Get_wifi_object_bss_parameter(apIns);
    BOOL enabled = FALSE;

    wifi_getApEnable(apIns-1, &enabled);

    if (enabled == FALSE) {
        wifi_util_dbg_print(WIFI_CTRL,"RDK_LOG_INFO,%s: wifi_getApEnable %d, %d \n", __FUNCTION__, apIns, enabled);
        return;
    }

    if (pcfg != NULL) {
        wifi_setApIsolationEnable(apIns-1,pcfg->isolation);
        wifi_util_dbg_print(WIFI_CTRL,"RDK_LOG_INFO,%s: wifi_setApIsolationEnable %d, %d \n", __FUNCTION__, apIns-1, pcfg->isolation);
    } else {
        wifi_util_dbg_print(WIFI_CTRL,"Wrong vap_index:%s:%d\r\n",__FUNCTION__, apIns);
    }
}

void Load_Hotspot_APIsolation_Settings(void)
{
    int count;
    int vap_index;
    wifi_vap_name_t hotspots[MAX_NUM_RADIOS*2];

    count = get_list_of_vap_names(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, hotspots, \
                                  sizeof(hotspots)/sizeof(wifi_vap_name_t), 1, VAP_PREFIX_HOTSPOT);
    for (int i = 0; i < count; i++) {
        vap_index = convert_vap_name_to_index(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, &hotspots[i][0]);
        Hotspot_APIsolation_Set(vap_index + 1);
    }
}

int set_bus_bool_param(bus_handle_t *handle, const char *paramNames, bool data_value)
{
    int rc = RETURN_ERR;
    raw_data_t data;

    data.data_type = bus_data_type_boolean;
    data.raw_data.b = data_value;

    rc = get_bus_descriptor()->bus_set_fn(handle, paramNames, &data);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_MGR, "[%s:%d] bus: bus_set_fn error param: %s\r\n", __func__,
            __LINE__, paramNames);
        return RETURN_ERR;
    }
    wifi_util_dbg_print(WIFI_MGR, "[%s:%d] bus: wifi bus set[%s]:value:%d\r\n", __func__, __LINE__,
        paramNames, data_value);
    return RETURN_OK;
}

static int switch_dfs_channel(void *arg)
{
    dfs_channel_data_t *dfs_channel_data = (dfs_channel_data_t *)arg;
    wifi_radio_operationParam_t *wifi_radio_oper_param = NULL;

    wifi_radio_oper_param = (wifi_radio_operationParam_t *)get_wifidb_radio_map(
        dfs_channel_data->radio_index);
    if (wifi_radio_oper_param == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:wrong index for radio map: %d\n", __FUNCTION__,
            dfs_channel_data->radio_index);
        return TIMER_TASK_ERROR;
    }

    wifi_radio_oper_param->channel = dfs_channel_data->dfs_channel;
    wifi_util_info_print(WIFI_CTRL, "%s:%d Switching to dfs_chan:%d \n", __func__, __LINE__,
        dfs_channel_data->dfs_channel);

    if (wifi_hal_setRadioOperatingParameters(dfs_channel_data->radio_index,
            wifi_radio_oper_param)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: setRadioOperating Parameters failed \n", __func__,
            __LINE__);
        return TIMER_TASK_ERROR;
    }

    free(arg);
    return TIMER_TASK_COMPLETE;
}

void update_apmld_map(apmld_map_t *apmld_map)
{
    wifi_vap_info_map_t *mgr_vap_info_map = NULL;
    unsigned int num_radios = getNumberRadios();
    int mld_id_to_idx[MLD_UNIT_COUNT];

    apmld_map->mld_group_count = 0;
    memset(apmld_map->mld_groups, 0, sizeof(apmld_map->mld_groups));
    memset(mld_id_to_idx, -1, sizeof(mld_id_to_idx));

    for (unsigned int r_idx = 0; r_idx < num_radios; r_idx++) {
        mgr_vap_info_map = get_wifidb_vap_map(r_idx);
        if (mgr_vap_info_map == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d get_wifidb_vap_map failed for radio: %d\n", __func__, __LINE__, r_idx);
            apmld_map->mld_group_count = 0;
            return;
        }

        for (unsigned int k = 0; k < mgr_vap_info_map->num_vaps; k++) {
            wifi_vap_info_t *vap_config = &mgr_vap_info_map->vap_array[k];
            wifi_mld_common_info_t *mld_info = &vap_config->u.bss_info.mld_info.common_info;
            unsigned int id = mld_info->mld_id;
            unsigned int mld_idx;

            if (isVapSTAMesh(vap_config->vap_index)) {
                wifi_util_dbg_print(WIFI_CTRL, "%s:%d VAP %s is a STA mesh, skip\n", __func__, __LINE__, vap_config->vap_name);
                continue;
            }

            if (!mld_info->mld_enable) {
                wifi_util_dbg_print(WIFI_CTRL, "%s:%d MLD disabled for id %d, skip\n", __func__, __LINE__, id);
                continue;
            }

            if (id >= MLD_UNIT_COUNT) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid MLD ID: %u\n", __func__, __LINE__, id);
                continue;
            }

            // Check if MLD ID already has an index
            if (mld_id_to_idx[id] == -1) {
                // New MLD ID
                if (apmld_map->mld_group_count >= MLD_UNIT_COUNT) {
                    wifi_util_error_print(WIFI_CTRL, "%s:%d MLD count exceeds maximum\n", __func__, __LINE__);
                    continue;
                }
                mld_idx = apmld_map->mld_group_count;
                mld_id_to_idx[id] = mld_idx;
                apmld_map->mld_group_count++;
            } else {
                // Existing MLD ID
                mld_idx = mld_id_to_idx[id];
            }

            // Store VAP in MLD group
            mld_group_t *mld_group = &apmld_map->mld_groups[mld_idx];
            if (mld_group->mld_vap_count < MAX_NUM_RADIOS) {
                mld_group->mld_vaps[mld_group->mld_vap_count] = vap_config;
                mld_group->mld_vap_count++;
            }
        }
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d Total MLD count = %d\n", __func__, __LINE__, apmld_map->mld_group_count);
}
