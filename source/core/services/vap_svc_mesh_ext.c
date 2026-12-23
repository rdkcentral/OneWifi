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
#include <errno.h>
#include "stdlib.h"
#include <sys/time.h>
#include <assert.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <unistd.h>
#include "const.h"
#include <unistd.h>
#include "vap_svc.h"
#include "wifi_ctrl.h"
#include "wifi_mgr.h"
#include "wifi_util.h"
#include "wifi_hal_rdk_framework.h"
#include "wifi_base.h"
#include "wifi_stubs.h"
#include "wifi_multiap.h"

#define SCORE_TIE_THRESHOLD 1
#define WIFI_VARIANT_BE 7
#define WIFI_VARIANT_AX 6
#define WIFI_VARIANT_AC 5
#define WIFI_VARIANT_N  4
#define WIFI_VARIANT_G  3
#define WIFI_VARIANT_B  2
#define WIFI_VARIANT_A  1
#define WIFI_VARIANT_ERROR 0

#define PATH_TO_RSSI_NORMALIZER_FILE "/tmp/rssi_normalizer_2_4.cfg"
#define DEFAULT_RSSI_NORMALIZER_2_4_VALUE 20

#define EXT_DISCONNECTION_NO_ACTION 0
#define EXT_DISCONNECTION_DISCONNECT 1
#define EXT_DISCONNECTION_DISCONNECT_AND_IGNORE_RADIO 2

#define MAX_STATUS_LEN 5
#define MAX_STR_LEN    128
#define MAC_ADDR_STR_LEN 18
#define MAX_IFACE_LEN   32
#define MAX_BUFF_LEN    256
#define MAX_TELEMETRY_BUFF_LEN 1024

//safe_strcat defined locally to accomodate the contents in the existing destination and 
//incoming source buffer to avoid overflow
#define safe_strcat(dst, max, src)  \
    do { \
        if ((src) == NULL) { \
            wifi_util_error_print(WIFI_CTRL, "%s:%d NULL src\n", __func__, __LINE__); \
        } else if ((strlen(dst) + strlen(src) + 1) > (max)) { \
            wifi_util_error_print(WIFI_CTRL, "%s:%d overflow prevented dst_len=%zu src_len=%zu max=%zu\n", \
                __func__, __LINE__, strlen(dst), strlen(src), (size_t)(max)); \
        } else { \
            strcat(dst, src); \
        } \
    } while(0)

static const char *wifi_health_log = "/rdklogs/logs/wifihealth.txt";
/**
 * @brief Temporary structure for sorting with computed scores
 */
typedef struct {
    bss_candidate_t *candidate;
    float score;
    int bucket;
} bss_score_entry_t;

static void swap_bss(bss_candidate_t *a, bss_candidate_t *b)
{
    bss_candidate_t t = *a;
    *a = *b;
    *b = t;
}
static int partition(bss_candidate_t *bss, int start, int end, int rssi_2_4_normalizer_val)
{
    int normalizer_val = 0;
    int pivot = bss[end].external_ap.rssi;
    int pidx = start;

    if (bss[end].radio_freq_band == WIFI_FREQUENCY_2_4_BAND) {
        pivot = bss[end].external_ap.rssi - rssi_2_4_normalizer_val;
    }

    for (int i = start; i < end; i++) {
        normalizer_val = 0;
        if (bss[i].radio_freq_band == WIFI_FREQUENCY_2_4_BAND) {
            normalizer_val = rssi_2_4_normalizer_val;
        }
        if ((bss[i].external_ap.rssi - normalizer_val) > pivot) {
            swap_bss(&bss[pidx], &bss[i]);
            pidx++;
        }
    }
    swap_bss(&bss[pidx], &bss[end]);
    return pidx;
}

#define DWELL_TIME_PATH "/nvram/wifi_dwell_time"
#define DEFAULT_DWELL_TIME_MS 50
static int get_dwell_time()
{
    FILE *fp = NULL;
    int dwell_time = DEFAULT_DWELL_TIME_MS;

    fp = fopen(DWELL_TIME_PATH, "r");
    if (fp == NULL) {
        return dwell_time;
    }
    if (fscanf(fp, "%d", &dwell_time) != 1) {
        dwell_time = DEFAULT_DWELL_TIME_MS;
    }
    fclose(fp);
    return dwell_time;
}

static void get_rssi_normalizer_value(char *path_to_file, int *rssi_2_4_normalizer_val)
{
    FILE *fp = fopen(path_to_file, "r");
    char buff[512] = {0};

    *rssi_2_4_normalizer_val = DEFAULT_RSSI_NORMALIZER_2_4_VALUE;

    if (fp) {
        int rc = fread(buff, 1, sizeof(buff) - 1, fp);
        fclose(fp);
        if (rc > 0 && isdigit(*buff)) {
            *rssi_2_4_normalizer_val = atoi(buff);
        }
    }
}

static void start_sorting_by_rssi(bss_candidate_t *bss, int start, int end, int rssi_2_4_normalizer_val)
{
    if (start < end) {
        int pidx = partition(bss, start, end, rssi_2_4_normalizer_val);

        start_sorting_by_rssi(bss, start, pidx - 1, rssi_2_4_normalizer_val);
        start_sorting_by_rssi(bss, pidx + 1, end, rssi_2_4_normalizer_val);
    }
}

void sort_bss_results_by_rssi(bss_candidate_t *bss, int start, int end)
{
    int rssi_2_4_normalizer_val = 0;

    get_rssi_normalizer_value(PATH_TO_RSSI_NORMALIZER_FILE, &rssi_2_4_normalizer_val);
    wifi_util_dbg_print(WIFI_CTRL, "%s():[%d] RSSI normalizer value [%d]\n", __FUNCTION__, __LINE__, rssi_2_4_normalizer_val);
    start_sorting_by_rssi(bss, start, end, rssi_2_4_normalizer_val);
}

int get_variant_rank(wifi_ieee80211Variant_t variant)
{
#ifdef CONFIG_IEEE80211BE
    if (variant & WIFI_80211_VARIANT_BE) return WIFI_VARIANT_BE;
#endif /* CONFIG_IEEE80211BE */
    if (variant & WIFI_80211_VARIANT_AX) return WIFI_VARIANT_AX;
    if (variant & WIFI_80211_VARIANT_AC) return WIFI_VARIANT_AC;
    if (variant & WIFI_80211_VARIANT_N)  return WIFI_VARIANT_N;
    if (variant & WIFI_80211_VARIANT_G)  return WIFI_VARIANT_G;
    if (variant & WIFI_80211_VARIANT_B)  return WIFI_VARIANT_B;
    if (variant & WIFI_80211_VARIANT_A)  return WIFI_VARIANT_A;
    return WIFI_VARIANT_ERROR;
}
/**
 * @brief Comparator for qsort - sorts by score (descending)
 */
static int compare_bss_scores(const void *a, const void *b) {
    float scoreA = ((bss_score_entry_t *)a)->score;
    float scoreB = ((bss_score_entry_t *)b)->score;
    // Descending order: if scoreA < scoreB, return positive
    return (scoreA < scoreB) - (scoreA > scoreB);
}

/**
 * @brief Sort and rank BSS candidates by computed score
 * @param scan_list Array of BSS candidates
 * @param count Number of candidates
 * @param config Radio-specific ignite configuration
 * @return Number of valid results on success, -1 on error
 */
int sort_bss_results_by_ranking(bss_candidate_t *scan_list, int count)
{
    if ((scan_list == NULL) || (count <= 0)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s %d Error in passing the values. Count : %d\n", __func__, __LINE__, count);
        return RETURN_ERR;
    }

    int valid_count = 0;
    float max_bucket1_snr = 0.0;
    float chutil_weighting_factor = 0.2;
    float snr_weighting_factor = 0.5;
    mac_addr_str_t bssid_str;
    ignite_config_t *ignite_config;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();

    // Allocate temporary scoring array
    bss_score_entry_t *scores = malloc(count * sizeof(bss_score_entry_t));
    if (!scores) {
        wifi_util_error_print(WIFI_CTRL, "%s %d Memory Allocation failure\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    for (int i = 0; i < count; i++) {
        int radio_index = 0;
        if (convert_freq_band_to_radio_index(scan_list[i].external_ap.oper_freq_band, &radio_index) == RETURN_ERR) {
             wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to get radio index for band %d\n",
                 __func__, __LINE__, scan_list[i].external_ap.oper_freq_band);
             free(scores);
             return RETURN_ERR;
        }
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d Scan-count : %d Ignite Threshold Values [ %s %f %f %f]\n", __func__, __LINE__, count, mgr->ignite_config[radio_index].ignite_name, mgr->ignite_config[radio_index].min_chanutil_threshold ,mgr->ignite_config[radio_index].max_chanutil_threshold , mgr->ignite_config[radio_index].SNR_difference);

        ignite_config = &mgr->ignite_config[radio_index];
        float chan_util = (float)scan_list[i].external_ap.chan_utilization;
        float snr = (float)scan_list[i].external_ap.snr;

        if (chan_util > ignite_config->max_chanutil_threshold) {
            wifi_util_dbg_print(WIFI_CTRL, "  -> CU %.2f ignored (above %.0f)\n", (float)scan_list[i].external_ap.chan_utilization, ignite_config->max_chanutil_threshold);
            continue;
        }

        // Allocate memory for candidate(valid entries) and copy data
        scores[valid_count].candidate = malloc(sizeof(bss_candidate_t));
        if (!scores[valid_count].candidate) {
            wifi_util_error_print(WIFI_CTRL, "%s %d Memory Allocation failure for candidate\n", __func__, __LINE__);
            // Free previously allocated candidates
            for (int j = 0; j < valid_count; j++) {
                free(scores[j].candidate);
            }
            free(scores);
            return RETURN_ERR;
        }
        *scores[valid_count].candidate = scan_list[i];
        scores[valid_count].bucket = (chan_util < ignite_config->min_chanutil_threshold) ? 1 : 2;
        scores[valid_count].score = snr - (chutil_weighting_factor * chan_util);

	    wifi_util_dbg_print(WIFI_CTRL, "[%s %d] BSSID : %s SNR : %f chan-util : %.2f bucket : %d score : %f", __func__, __LINE__, to_mac_str(scan_list[i].external_ap.bssid, bssid_str), snr, chan_util, scores[valid_count].bucket,  scores[valid_count].score);
    // Track max SNR in bucket 1
        if (scores[valid_count].bucket == 1 && snr > max_bucket1_snr) {
            max_bucket1_snr = snr;
        }
        valid_count++;
    }

    if (valid_count == 0) {
        wifi_util_error_print(WIFI_CTRL, "[%s %d] No valid scan count..\n", __func__, __LINE__);
        free(scores);
        return RETURN_OK;  // No valid results
    }
    wifi_util_dbg_print(WIFI_CTRL, "[%s %d] valid-count : %d max_bucket1_snr : %f\n", __func__, __LINE__, valid_count, max_bucket1_snr);

    // Step 2: Apply SNR advantage rule for bucket 2
    for (int i = 0; i < valid_count; i++) {
        float snr_diff = 0.0;
        if (scores[i].bucket == 2) {
            int radio_index = 0;
	        float snr_bucket2 = 0.0;
            if (convert_freq_band_to_radio_index(scan_list[i].external_ap.oper_freq_band,
                    &radio_index) == RETURN_ERR) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to get radio index for band %d\n",
                    __func__, __LINE__, scan_list[i].external_ap.oper_freq_band);
                free(scores);
                return RETURN_ERR;
            }
            wifi_util_dbg_print(WIFI_CTRL,
                "%s:%d Scan-count : %d Ignite Threshold Values [ %s %f %f %f]\n", __func__,
                __LINE__, count, mgr->ignite_config[radio_index].ignite_name,
                mgr->ignite_config[radio_index].min_chanutil_threshold,
                mgr->ignite_config[radio_index].max_chanutil_threshold,
                mgr->ignite_config[radio_index].SNR_difference);
            ignite_config_t *cfg = &mgr->ignite_config[radio_index];
	        snr_bucket2 = (float)scores[i].candidate->external_ap.snr;
            snr_diff = snr_bucket2 - max_bucket1_snr;
            wifi_util_dbg_print(WIFI_CTRL, "[%s %d] BSSID : %s SNR : %f snr_diff : %f\n", __func__,
                __LINE__, to_mac_str(scores[i].candidate->external_ap.bssid, bssid_str),
                snr_bucket2, snr_diff);
            if (snr_diff > cfg->SNR_difference) {
                scores[i].score += snr_diff * snr_weighting_factor;
            }
        }
        wifi_util_dbg_print(WIFI_CTRL, "[%s %d] score : %f\n", __func__, __LINE__, scores[i].score);
    }

    // Step 3: Sort by descending score
    qsort(scores, valid_count, sizeof(bss_score_entry_t), compare_bss_scores);

    float base_score = scores[0].score; /* fixed reference */

    for (int i = 1; i < valid_count; i++) {
        wifi_util_dbg_print(WIFI_CTRL, "[%s %d] base-score:%.4f score:%.4f\n", __func__, __LINE__,
            base_score, scores[i].score);
        float diff = base_score - scores[i].score;

        if (diff > SCORE_TIE_THRESHOLD)
            break; /* sorted — everything beyond is also out of range */

        int rank0 = get_variant_rank(scores[0].candidate->external_ap.oper_standards);
        int rank1 = get_variant_rank(scores[i].candidate->external_ap.oper_standards);

        wifi_util_dbg_print(WIFI_CTRL,
            "%s:%d variant-check i=%d diff=%.4f base-score=%.4f "
            "rank[0]=%d rank[i]=%d\n",
            __func__, __LINE__, i, diff, base_score, rank0, rank1);

        if (rank1 > rank0) {
            bss_score_entry_t tmp = scores[0];
            scores[0] = scores[i];
            scores[i] = tmp;
        }
    }

    // Step 5: Copy sorted results back to scan_list
    for (int i = 0; i < valid_count; i++) {
        scan_list[i] = *scores[i].candidate;
        wifi_util_dbg_print(WIFI_CTRL, "[%s %d] List : %d %s %f\n", __func__, __LINE__, i, to_mac_str(scan_list[i].external_ap.bssid, bssid_str), scores[i].score);
    }

    // Free allocated candidate memory
    for (int i = 0; i < valid_count; i++) {
        free(scores[i].candidate);
    }
    free(scores);
    return valid_count;
}

bool vap_svc_is_mesh_ext(unsigned int vap_index)
{
    return isVapSTAMesh(vap_index) ? true : false;
}


void cancel_all_running_timer(vap_svc_t *svc)
{
    vap_svc_ext_t *l_ext;
    wifi_ctrl_t *l_ctrl;

    l_ctrl = svc->ctrl;
    l_ext = &svc->u.ext;

    wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel all started timer\r\n", __func__, __LINE__);
    if (l_ext->ext_connect_algo_processor_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_connect_algo_processor_id);
        l_ext->ext_connect_algo_processor_id = 0;
    }
    if (l_ext->ext_scan_result_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_scan_result_timeout_handler_id);
        l_ext->ext_scan_result_timeout_handler_id = 0;
    }
    if (l_ext->ext_scan_result_wait_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_scan_result_wait_timeout_handler_id);
        l_ext->ext_scan_result_wait_timeout_handler_id = 0;
    }
    if (l_ext->ext_conn_status_ind_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_conn_status_ind_timeout_handler_id);
        l_ext->ext_conn_status_ind_timeout_handler_id = 0;
    }
    if (l_ext->ext_csa_wait_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_csa_wait_timeout_handler_id);
        l_ext->ext_csa_wait_timeout_handler_id = 0;
    }
    if (l_ext->ext_connected_scan_result_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_connected_scan_result_timeout_handler_id);
        l_ext->ext_connected_scan_result_timeout_handler_id = 0;
    }
    if (l_ext->ext_disconnection_event_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_disconnection_event_timeout_handler_id);
        l_ext->ext_disconnection_event_timeout_handler_id = 0;
    }
    if (l_ext->ext_udhcp_ip_check_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_udhcp_ip_check_id);
        l_ext->ext_udhcp_ip_check_id = 0;
    }
    if (l_ext->ext_udhcp_disconnect_event_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_udhcp_disconnect_event_timeout_handler_id);
        l_ext->ext_udhcp_disconnect_event_timeout_handler_id = 0;
    }
    if (l_ext->ext_trigger_disconnection_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel started timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_trigger_disconnection_timeout_handler_id);
        l_ext->ext_trigger_disconnection_timeout_handler_id = 0;
    }
}

static char *ext_conn_state_to_str(connection_state_t conn_state)
{
    switch (conn_state) {
    case connection_state_disconnected_scan_list_none:
        return "disconnected_scan_list_none";
    case connection_state_disconnected_scan_list_in_progress:
        return "disconnected_scan_list_in_progress";
    case connection_state_disconnected_scan_list_all:
        return "disconnected_scan_list_all";
    case connection_state_disconnected_steady:
        return "disconnected_steady";
    case connection_state_connection_in_progress:
        return "connection_in_progress";
    case connection_state_connection_to_lcb_in_progress:
        return "connection_to_lcb_in_progress";
    case connection_state_connection_to_nb_in_progress:
        return "connection_to_nb_in_progress";
    case connection_state_connected:
        return "connected";
    case connection_state_connected_wait_for_csa:
        return "connected_wait_for_csa";
    case connection_state_connected_scan_list:
        return "connected_scan_list";
    case connection_state_disconnection_in_progress:
        return "disconnection_in_progress";
#ifdef UWM_EXT_WPS_SUPPORT
    case connection_state_set_wps_sta_mode_started:
        return "set_wps_sta_mode_started";
    case connection_state_set_wps_sta_mode:
        return "set_wps_sta_mode";
    case connection_state_set_wps_sta_mode_completed:
        return "set_wps_sta_mode_completed";
#endif
    default:
        break;
    }

    return "undefined state";
}

static char *ext_conn_status_to_str(wifi_connection_status_t status)
{
    switch (status) {
    case wifi_connection_status_disabled:
        return "disabled";
    case wifi_connection_status_disconnected:
        return "disconnected";
    case wifi_connection_status_connected:
        return "connected";
    case wifi_connection_status_ap_not_found:
        return "not found";
    default:
        break;
    }

    return "undefined status";
}

static void ext_set_conn_state(vap_svc_ext_t *ext, connection_state_t new_conn_state,
    const char *func, int line)
{
    wifi_util_info_print(WIFI_CTRL, "%s:%d change connection state: %s -> %s\r\n", func, line,
        ext_conn_state_to_str(ext->conn_state), ext_conn_state_to_str(new_conn_state));
    ext->conn_state = new_conn_state;
}

static void schedule_connect_sm(vap_svc_t *svc)
{
    wifi_ctrl_t *ctrl = svc->ctrl;
    vap_svc_ext_t *ext = &svc->u.ext;

    if (ext->ext_connect_algo_processor_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d cancel started timer\n", __func__, __LINE__);
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_connect_algo_processor_id);
        ext->ext_connect_algo_processor_id = 0;
    }

    scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_connect_algo_processor_id,
        process_ext_connect_algorithm, svc, EXT_CONNECT_ALGO_PROCESSOR_INTERVAL, 1, FALSE);
}

void ext_incomplete_scan_list(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    ext->wait_scan_result++;
    if (ext->wait_scan_result > MAX_SCAN_RESULT_WAIT) {
        ext->wait_scan_result = 0;
        ext_set_conn_state(ext, connection_state_disconnected_scan_list_all, __func__, __LINE__);
        ext->scanned_radios = 0;
        schedule_connect_sm(svc);
    }
}

int process_scan_result_timeout(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d scan result timeout\n", __func__, __LINE__);

    ext->ext_scan_result_timeout_handler_id = 0;

    if (ext->conn_state == connection_state_disconnected_scan_list_none) {
        schedule_connect_sm(svc);
    }
    return 0;
}

static int process_ext_connect_event_timeout(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    ext->ext_conn_status_ind_timeout_handler_id = 0;

    if (ext->conn_state != connection_state_connection_in_progress &&
            ext->conn_state != connection_state_connection_to_lcb_in_progress &&
            ext->conn_state != connection_state_connection_to_nb_in_progress) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d not received connection event, exit due to "
            "connection state: %s\n", __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));
        ext->conn_retry = 0;
        return 0;
    }

    if (ext->conn_retry >= STA_MAX_CONNECT_ATTEMPT) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d not received connection event\n", __func__,
            __LINE__);
        ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
        schedule_connect_sm(svc);
        ext->conn_retry = 0;
        return 0;
    }

    ext->conn_retry++;
    wifi_util_error_print(WIFI_CTRL, "%s:%d not received connection event, retry\n", __func__,
        __LINE__);
    schedule_connect_sm(svc);

    return 0;
}

int process_disconnection_event_timeout(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    if (ext->conn_state == connection_state_disconnection_in_progress) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d !!!!!!!ERROR!!!!!!! Not received disconnection event \n", __func__, __LINE__);
        ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
        schedule_connect_sm(svc);
    }

    return 0;
}

static int process_udhcp_disconnect_event_timeout(vap_svc_t *svc)
{
    wifi_ctrl_t *ctrl = svc->ctrl;
    vap_svc_ext_t *ext = &svc->u.ext;

    ext->ext_udhcp_disconnect_event_timeout_handler_id = 0;

    if (ext->conn_state != connection_state_connected) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d not received disconnection event, exit due to "
            "connection state: %s\n", __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));
        ext->disconn_retry = 0;
        return 0;
    }

    if (ext->disconn_retry >= STA_MAX_DISCONNECT_ATTEMPT) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d not received disconnection event\n", __func__,
            __LINE__);
        ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
        schedule_connect_sm(svc);
        ext->disconn_retry = 0;
        return 0;
    }

    wifi_util_error_print(WIFI_CTRL, "%s:%d not received disconnection event, retry\n", __func__,
        __LINE__);

    ext->disconn_retry++;

    wifi_util_info_print(WIFI_CTRL, "%s:%d execute sta disconnect for vap index: %d\n",
        __func__, __LINE__, ext->connected_vap_index);
    if (wifi_hal_disconnect(ext->connected_vap_index) == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d sta disconnect failed for vap index: %d, "
            "retry after timeout\n", __func__, __LINE__, ext->connected_vap_index);
    }

    scheduler_add_timer_task(ctrl->sched, FALSE,
        &ext->ext_udhcp_disconnect_event_timeout_handler_id, process_udhcp_disconnect_event_timeout,
        svc, EXT_DISCONNECTION_IND_TIMEOUT, 1, FALSE);

    return 0;
}

static int process_trigger_disconnection_event_timeout(vap_svc_t *svc)
{
    wifi_ctrl_t *ctrl = svc->ctrl;
    vap_svc_ext_t *ext = &svc->u.ext;

    ext->ext_trigger_disconnection_timeout_handler_id = 0;

    if (ext->conn_state != connection_state_connected) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d not received disconnection event, exit due to "
            "connection state: %s\n", __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));
        ext->disconn_retry = 0;
        return 0;
    }

    if (ext->disconn_retry >= STA_MAX_DISCONNECT_ATTEMPT) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d not received disconnection event\n", __func__,
            __LINE__);
        ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
        schedule_connect_sm(svc);
        ext->disconn_retry = 0;
        return 0;
    }

    wifi_util_error_print(WIFI_CTRL, "%s:%d not received disconnection event, retry\n", __func__,
        __LINE__);

    ext->disconn_retry++;

    wifi_util_info_print(WIFI_CTRL, "%s:%d execute sta disconnect for vap index: %d\n", __func__,
        __LINE__, ext->connected_vap_index);
    if (wifi_hal_disconnect(ext->connected_vap_index) == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d sta disconnect failed for vap index: %d, "
            "retry after timeout\n", __func__, __LINE__, ext->connected_vap_index);
    }

    scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_trigger_disconnection_timeout_handler_id,
        process_trigger_disconnection_event_timeout, svc, EXT_DISCONNECTION_IND_TIMEOUT, 1, FALSE);

    return 0;
}

static int validate_ip(const char *ip, int family) {
    char buf[sizeof(struct in6_addr)] = {0};
    wifi_util_info_print(WIFI_CTRL,"%s:%d IP : %s Family : %d\n", __func__, __LINE__, ip, family);
    return (inet_pton(family, ip, buf) == 1);
}

int has_valid_ip(const char *iface) {
    struct ifaddrs *ifaddr, *ifa;
    char addr[INET6_ADDRSTRLEN];
    bool found = 0;

    if (getifaddrs(&ifaddr) == -1) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Failed in getifaddrs\n", __func__, __LINE__);
        return 0; // failure
    }

    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr)
            continue;

        wifi_util_dbg_print(WIFI_CTRL,"%s:%d ifa-name : %s iface : %s\n", __func__, __LINE__, ifa->ifa_name, iface);
        if (strcmp(ifa->ifa_name, iface) != 0)
            continue;

        int family = ifa->ifa_addr->sa_family;

        if (family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, addr, sizeof(addr))) {
                if (validate_ip(addr, AF_INET)) {
                    wifi_util_info_print(WIFI_CTRL,"%s:%d Valid IPv4 on %s: %s\n", __func__, __LINE__, iface, addr);
                    found = 1;
                    break; // return immediately if at least one valid IP
                }
            }
        } else if (family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (inet_ntop(AF_INET6, &sin6->sin6_addr, addr, sizeof(addr))) {
                if (validate_ip(addr, AF_INET6)) {
                    wifi_util_info_print(WIFI_CTRL,"%s:%d Valid IPv6 on %s: %s\n", __func__, __LINE__, iface, addr);
                    found = 1;
                    break; // return immediately if at least one valid IP
                }
            }
        }
    }

    freeifaddrs(ifaddr);
    return found;
}

int process_udhcp_ip_check(vap_svc_t *svc)
{
    static int ip_check_count = 0;
    struct sockaddr_in sa;
    char value[128];
    char file_name[128];
    char command[256];
    size_t len = 0;
    wifi_interface_name_t *interface_name;
    FILE *fp = NULL;
    vap_svc_ext_t *ext;
    wifi_ctrl_t *ctrl;
    ctrl = svc->ctrl;
    ext = &svc->u.ext;
    
    wifi_util_info_print(WIFI_CTRL, "%s:%d RF-Status value : %d\n", __func__, __LINE__, ctrl->rf_status_down);
    if (ctrl->rf_status_down == false) {
        memset(value, '\0', sizeof(value));
        memset(value, '\0', sizeof(file_name));
        memset(command, '\0', sizeof(command));
        interface_name = get_interface_name_for_vap_index(ext->connected_vap_index, svc->prop);
        if ((interface_name == NULL) && (ip_check_count < EXT_UDHCP_IP_CHECK_NUM)) {
            wifi_util_dbg_print(WIFI_CTRL,
                "%s:%d Unable to fetch proper Interface name for connected index%d\n", __func__,
                __LINE__, ext->connected_vap_index);
            ip_check_count++;
            return 0;
        }
        snprintf(file_name, sizeof(file_name), "/var/run/udhcpc-%s.opts", *interface_name);
        snprintf(command, sizeof(command), "grep \"ip=\" %s | cut -d '=' -f 2", file_name);
        if ((ip_check_count < EXT_UDHCP_IP_CHECK_NUM) &&
            (ext->conn_state == connection_state_connected)) {
            if (access(file_name, F_OK) == 0) {
                fp = popen(command, "r");
                if (fp != NULL) {
                    fgets(value, sizeof(value), fp);
                    len = strlen(value);
                    if (len > 0) {
                        value[len - 1] = '\0';
                        if ((inet_pton(AF_INET, value, &(sa.sin_addr)) == 1) ||
                            (inet_pton(AF_INET6, value, &(sa.sin_addr)) == 1)) {
                            scheduler_cancel_timer_task(ctrl->sched, ext->ext_udhcp_ip_check_id);
                            ext->ext_udhcp_ip_check_id = 0;
                            ip_check_count = 0;
                            pclose(fp);
                            return 0;
                        }
                    }
                    pclose(fp);
                }
            }
        }
    } else {
        if ((ip_check_count < EXT_UDHCP_IP_CHECK_NUM) &&
            (ext->conn_state == connection_state_connected)) {
            char iface[MAX_IFACE_LEN] = "brww0";
            char tmp[MAX_STR_LEN] = { 0 };
            get_formatted_time(tmp);
            if (has_valid_ip(iface)) {
                write_to_file(wifi_health_log, "%s WIFI_IGNITE_VALID_IP_BRWW0:True\n", tmp);
                get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_VALID_IP_BRWW0", "True");
                wifi_util_info_print(WIFI_CTRL,
                    "IGNITE_RF_DOWN: Received Valid IP address on brww0 interface\n");
                scheduler_cancel_timer_task(ctrl->sched, ext->ext_udhcp_ip_check_id);
                ext->ext_udhcp_ip_check_id = 0;
                ip_check_count = 0;
                return 0;
            } else {
                write_to_file(wifi_health_log, "\n%s WIFI_IGNITE_VALID_IP_BRWW0:False\n", tmp);
                get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_VALID_IP_BRWW0", "False");
                wifi_util_error_print(WIFI_CTRL,
                    "IGNITE_RF_DOWN: Invalid IP address detected on brww0 interface\n");
            }
        }
    }

    if (ip_check_count >= EXT_UDHCP_IP_CHECK_NUM) {
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_udhcp_ip_check_id);
        ext->ext_udhcp_ip_check_id = 0;
        ip_check_count = 0;
        wifi_util_error_print(WIFI_CTRL, "%s:%d No IP on connected interface triggering a disconnect\n", __func__, __LINE__);
        apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_command, wifi_event_type_udhcp_ip_fail, ext);
        ext->disconn_retry++;
        wifi_util_info_print(WIFI_CTRL, "%s:%d execute sta disconnect for vap index: %d\n",
            __func__, __LINE__, ext->connected_vap_index);
        if (wifi_hal_disconnect(ext->connected_vap_index) == RETURN_ERR) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d sta disconnect failed for vap index:%d, "
                "retry after timeout\n", __func__, __LINE__, ext->connected_vap_index);
        }
        scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_udhcp_disconnect_event_timeout_handler_id,
            process_udhcp_disconnect_event_timeout, svc, 
        EXT_DISCONNECTION_IND_TIMEOUT, 1, FALSE);
        return 0;
    }

    ip_check_count++;
    return 0;
}

void cancel_scan_result_timer(wifi_ctrl_t *l_ctrl, vap_svc_ext_t *l_ext)
{
    if (l_ext->ext_scan_result_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel wifi start scan timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_scan_result_timeout_handler_id);
        l_ext->ext_scan_result_timeout_handler_id = 0;
    }
    if (l_ext->ext_connected_scan_result_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel wifi start scan timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(l_ctrl->sched, l_ext->ext_connected_scan_result_timeout_handler_id);
        l_ext->ext_connected_scan_result_timeout_handler_id = 0;
    }
}

void ext_start_scan(vap_svc_t *svc)
{
    vap_svc_ext_t   *ext;
    wifi_ctrl_t *ctrl;
    unsigned int radio_index;
    ssid_t ssid;
    wifi_channels_list_t channels;
    wifi_radio_operationParam_t *radio_oper_param;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    INT num_channels;
    INT channels_list[MAX_CHANNELS];
    INT mode = WIFI_RADIO_SCAN_MODE_OFFCHAN;

    ctrl = svc->ctrl;
    ext = &svc->u.ext;

    if (ext->conn_state != connection_state_disconnected_scan_list_none) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d wifi_scan completed, current state: %s\r\n",__func__,
            __LINE__, ext_conn_state_to_str(ext->conn_state));
        return;
    }

    cancel_scan_result_timer(ctrl, ext);
    wifi_util_dbg_print(WIFI_CTRL,"%s:%d Enter......\r\n",__func__, __LINE__);
    // first free up scan list
    if (ext->candidates_list.scan_list != NULL) {
        ext->candidates_list.scan_count = 0;
        free(ext->candidates_list.scan_list);
        ext->candidates_list.scan_list = NULL;
    }
    ext->scanned_radios = 0;
#ifndef FEATURE_SINGLE_PHY
    for (radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
        radio_oper_param = get_wifidb_radio_map(radio_index);
        if (radio_oper_param->band == WIFI_FREQUENCY_6_BAND) {
            if (get_sta_ssid_from_radio_config_by_radio_index(radio_index, ssid) == 0 &&
                strlen(ssid) > 0) {
                wifi_hal_rnr_init(radio_index, ssid);
                wifi_util_dbg_print(WIFI_CTRL,
                    "%s:%d [RNR] init with 6G STA ssid=\"%s\" radio=%u\n",
                    __func__, __LINE__, ssid, radio_index);
            }
            break;
        }
    }
#endif
    int dwell_time = get_dwell_time();
    for (radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
        if (ext->is_radio_ignored == true && radio_index == ext->ignored_radio_index) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d ignore radio index %u\n", __func__, __LINE__,
                radio_index);
            ext->scanned_radios++;
            ext->is_radio_ignored = false;
            ext->ignored_radio_index = 0;
            continue;
        }

        if (ext->is_on_channel) {
            mode = WIFI_RADIO_SCAN_MODE_ONCHAN;
        }

        radio_oper_param = get_wifidb_radio_map(radio_index);

        if (radio_oper_param->band == WIFI_FREQUENCY_6_BAND) {
            wifi_util_dbg_print(WIFI_CTRL,
                "%s:%d [RNR] defer 6G radio %u\n", __func__, __LINE__, radio_index);
            continue;
        }

        if (get_allowed_channels(radio_oper_param->band, &mgr->hal_cap.wifi_prop.radiocap[radio_index],
                channels_list, &num_channels,
                radio_oper_param->DfsEnabled) != RETURN_OK) {
            continue;
        }
        (void)memcpy(channels.channels_list, channels_list,
               sizeof(*channels_list) * num_channels);
        channels.num_channels = num_channels;

        if (get_sta_ssid_from_radio_config_by_radio_index(radio_index, ssid)) {
            // Didn't find a STA for this radio index
            continue;
        }
        if (strlen(ssid) == 0) {
            // SSID is wildcard SSID
            continue;
        }

        wifi_util_dbg_print(WIFI_CTRL, "%s:%d start Scan on radio index %u\n", __func__, __LINE__,
            radio_index);
        wifi_hal_startScan(radio_index, mode, dwell_time, channels.num_channels,
            channels.channels_list);
    }
    ext->is_on_channel = false;
    scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_scan_result_timeout_handler_id,
                process_scan_result_timeout, svc,
                EXT_SCAN_RESULT_TIMEOUT, 1, FALSE);
}

void ext_process_scan_list(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    if (ext->conn_state != connection_state_connection_in_progress) {
        wifi_util_info_print(WIFI_CTRL,"%s:%d start wifi connection:%s scan_count:%d\n", __func__,
            __LINE__, ext_conn_state_to_str(ext->conn_state), ext->candidates_list.scan_count);
        ext->wait_scan_result = 0;
        // process scan list, arrange candidates according to policies
        if (ext->candidates_list.scan_count != 0) {
            ext_set_conn_state(ext, connection_state_connection_in_progress, __func__, __LINE__);
        } else {
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
             __LINE__);
        }
        schedule_connect_sm(svc);
    } else {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d wifi connection already in process state\n",__func__, __LINE__);
    }
}

// A BSSID was requested with its channel and is still waiting for its scan
static bool ext_new_bss_pending(vap_svc_ext_t *ext)
{
    return ext->new_bss_on_channel && is_bssid_valid(ext->new_bss.external_ap.bssid);
}

// The pending BSSID is among the scan results, on the channel that was scanned
static bool ext_new_bss_in_results(vap_svc_ext_t *ext, scan_results_t *results)
{
    unsigned int i;
    unsigned char channel = 0;

    for (i = 0; i < results->num && i < MAX_SCANNED_VAPS; i++) {
        convert_freq_to_channel(results->bss[i].freq, &channel);
        if (channel == ext->go_to_channel &&
            memcmp(results->bss[i].bssid, ext->new_bss.external_ap.bssid, sizeof(bssid_t)) == 0) {
            return true;
        }
    }
    return false;
}

// Drops a BSSID that was requested with its channel and is not found there, and reports it; the STA stays connected.
static void ext_new_bss_not_found(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;
    rdk_sta_data_t sta_data;
    mac_addr_str_t bssid_str;

    if (!ext_new_bss_pending(ext)) {
        return;
    }

    wifi_util_info_print(WIFI_CTRL,
        "%s:%d requested bssid %s not found on channel %d, "
        "staying connected\n",
        __func__, __LINE__, to_mac_str(ext->new_bss.external_ap.bssid, bssid_str), ext->go_to_channel);

    memset(&sta_data, 0, sizeof(rdk_sta_data_t));
    sta_data.stats.vap_index = ext->new_bss.vap_index;
    sta_data.stats.connect_status = wifi_connection_status_ap_not_found;
    memcpy(sta_data.bss_info.bssid, ext->new_bss.external_ap.bssid, sizeof(bssid_t));
    push_event_to_ctrl_queue(&sta_data, sizeof(rdk_sta_data_t), wifi_event_type_command,
        wifi_event_type_backhaul_steer_result, NULL);

    memset(&ext->new_bss, 0, sizeof(bss_candidate_t));
}

int process_connected_scan_result_timeout(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    ext->ext_connected_scan_result_timeout_handler_id = 0;

    if (ext->conn_state == connection_state_connected_scan_list) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d Time out on connected scan \n", __func__, __LINE__);
        ext_new_bss_not_found(svc);
        ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
        schedule_connect_sm(svc);
    }

    return 0;
}

void ext_connected_scan(vap_svc_t *svc)
{
    if (svc == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d NULL pointer\n", __func__, __LINE__);
        return;
    }
    wifi_util_dbg_print(WIFI_CTRL,"%s:%d Enter \n", __func__, __LINE__);

    vap_svc_ext_t *ext;
    wifi_ctrl_t *ctrl;

    ctrl = svc->ctrl;
    ext = &svc->u.ext;
    unsigned int radio_index = 0;
    radio_index = get_radio_index_for_vap_index(svc->prop, ext->connected_vap_index);
    int dwell_time = get_dwell_time();

    if (ext->conn_state == connection_state_connected_scan_list) {
        cancel_scan_result_timer(ctrl, ext);
        if (ext->candidates_list.scan_list != NULL) {
            ext->candidates_list.scan_count = 0;
            free(ext->candidates_list.scan_list);
            ext->candidates_list.scan_list = NULL;
        }

        wifi_util_dbg_print(WIFI_CTRL,"%s:%d start Scan on radio index %d channel %d\n", __func__, __LINE__, radio_index, ext->go_to_channel);
        wifi_hal_startScan(radio_index, WIFI_RADIO_SCAN_MODE_OFFCHAN, dwell_time, 1, &ext->go_to_channel); 
    }
    
    scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_connected_scan_result_timeout_handler_id,
                process_connected_scan_result_timeout, svc,
                EXT_SCAN_RESULT_TIMEOUT, 1, FALSE);
    return;
}

int csa_wait_timeout(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    if (svc == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d NULL pointer\n", __func__, __LINE__);
        return 0;
    }

    wifi_util_dbg_print(WIFI_CTRL,"%s:%d Enter \n", __func__, __LINE__);

    ext->ext_csa_wait_timeout_handler_id = 0;

    if (ext->conn_state == connection_state_connected_wait_for_csa) {
        ext_set_conn_state(ext, connection_state_connected_scan_list, __func__, __LINE__);
        schedule_connect_sm(svc);
    }

    return 0;
}

void ext_wait_for_csa(vap_svc_t *svc)
{

    if (svc == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d NULL pointer\n", __func__, __LINE__);
        return;
    }

    wifi_util_dbg_print(WIFI_CTRL,"%s:%d Enter\n", __func__, __LINE__);
    vap_svc_ext_t   *ext;
    wifi_ctrl_t *ctrl;

    ctrl = svc->ctrl;
    ext = &svc->u.ext;

    if (ext->conn_state == connection_state_connected_wait_for_csa) {
        scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_csa_wait_timeout_handler_id,
                    csa_wait_timeout, svc,
                    EXT_CSA_WAIT_TIMEOUT, 1, FALSE);
    }

    return;
}

static void ext_try_disconnecting(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;
    wifi_ctrl_t *ctrl = svc->ctrl;

    if (ext->conn_state != connection_state_disconnection_in_progress) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d ignore disconnection request due to "
            "connection state: %s\n", __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));
        return;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d execute sta disconnect for vap index: %d\n", __func__,
        __LINE__, ext->connected_vap_index);

    if (wifi_hal_disconnect(ext->connected_vap_index) == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d sta disconnect failed for vap index: %d\n",
            __func__, __LINE__, ext->connected_vap_index);
        process_disconnection_event_timeout(svc);
        return;
    }

    scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_disconnection_event_timeout_handler_id,
        process_disconnection_event_timeout, svc, EXT_DISCONNECTION_IND_TIMEOUT, 1, FALSE);
}

static void reset_sta_state(vap_svc_t *svc, unsigned int vap_index)
{
    unsigned int i;
    int radio_index;
    wifi_vap_info_map_t *vap_map;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();

    radio_index = get_radio_index_for_vap_index(svc->prop, vap_index);
    if (radio_index == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to get radio index for vap index %u\n",
            __func__, __LINE__, vap_index);
        return;
    }

    vap_map = &mgr->radio_config[radio_index].vaps.vap_map;
    for (i = 0; i < vap_map->num_vaps; i++) {
        if (vap_map->vap_array[i].vap_index == vap_index) {
            vap_map->vap_array[i].u.sta_info.conn_status = wifi_connection_status_disabled;
            break;
        }
    }
}

static bool ext_channel_block_in_nop(const wifi_radio_operationParam_t *radio_params,
    wifi_freq_bands_t band, unsigned int channel, wifi_channelBandwidth_t width)
{
    unsigned int i, span, first;
    int map_channel;

    if ((band != WIFI_FREQUENCY_5_BAND && band != WIFI_FREQUENCY_5L_BAND &&
            band != WIFI_FREQUENCY_5H_BAND) || channel < 36) {
        return false;
    }

    switch (width) {
        case WIFI_CHANNELBANDWIDTH_160MHZ:
            span = 32;
            break;
        case WIFI_CHANNELBANDWIDTH_80MHZ:
        case WIFI_CHANNELBANDWIDTH_80_80MHZ:
            span = 16;
            break;
        case WIFI_CHANNELBANDWIDTH_40MHZ:
            span = 8;
            break;
        case WIFI_CHANNELBANDWIDTH_20MHZ:
        default:
            /* HAL scan results default missing width information to 20 MHz. */
            span = 4;
            break;
    }

    first = 36 + ((channel - 36) / span) * span;
    for (i = 0; i < sizeof(radio_params->channel_map) / sizeof(radio_params->channel_map[0]); i++) {
        map_channel = radio_params->channel_map[i].ch_number;
        if (map_channel >= (int)first && map_channel < (int)(first + span) &&
            radio_params->channel_map[i].ch_state == CHAN_STATE_DFS_NOP_START) {
            return true;
        }
    }

    return false;
}

void ext_try_connecting(vap_svc_t *svc)
{
    vap_svc_ext_t   *ext;
    unsigned int i, vap_index, radio_index;
    bss_candidate_t         *candidate;
    mac_addr_str_t bssid_str;
    bss_candidate_t *temp = NULL;
    bss_candidate_t *new_bss = NULL;
    bss_candidate_t *last_connected_bss = NULL;
    bool found_at_least_one_candidate = false;
    bool candidate_valid;
    wifi_ctrl_t *ctrl;
    wifi_mgr_t *mgr;
    wifi_radio_operationParam_t *radio_params;
    unsigned char candidate_channel;

    ctrl = svc->ctrl;
    ext = &svc->u.ext;

    if (ext->conn_state == connection_state_connection_to_nb_in_progress) {
        candidate = &ext->new_bss;
        candidate->conn_retry_attempt++;
        found_at_least_one_candidate = true;
    } else if (ext->conn_state == connection_state_connection_to_lcb_in_progress) {
        found_at_least_one_candidate = true;
        candidate = &ext->last_connected_bss;
        candidate->conn_retry_attempt++;
    } else if (ext->conn_state == connection_state_connection_in_progress) {
        candidate = ext->candidates_list.scan_list;
        bool new_bss_is_set = false;
        unsigned char zero_mac[6] = {0};

        // Check if new_bss.external_ap.bssid is not empty
        if (memcmp(ext->new_bss.external_ap.bssid, zero_mac, sizeof(zero_mac)) != 0) {
            new_bss_is_set = true;
        }

        for (i = 0; i < ext->candidates_list.scan_count; i++) {
            if (temp == NULL && (candidate->conn_attempt == connection_attempt_wait) &&
                (candidate->conn_retry_attempt < STA_MAX_CONNECT_ATTEMPT)) {
                temp = candidate;
            }
            if (new_bss == NULL &&
                !memcmp(candidate->external_ap.bssid, ext->new_bss.external_ap.bssid,
                    sizeof(candidate->external_ap.bssid))) {
                new_bss = candidate;
                break;
            } else if (last_connected_bss == NULL &&
                !memcmp(candidate->external_ap.bssid, ext->last_connected_bss.external_ap.bssid,
                    sizeof(candidate->external_ap.bssid))) {
                last_connected_bss = candidate;
            }

            candidate++;
        }

        // If new_bss is set but not found in candidate list, trigger scanning (max 2 times)
        if (new_bss_is_set && new_bss == NULL && ext->new_bss_scan_retry < 2) {
            ext->new_bss_scan_retry++;
            wifi_util_info_print(WIFI_CTRL, "%s:%d: new_bss BSSID not found in candidate list, "
                "triggering scan (attempt %d/2)\n", __func__, __LINE__, ext->new_bss_scan_retry);
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
            schedule_connect_sm(svc);
            return;
        }

        // If max retries reached and new_bss still not found, clear it
        if (new_bss_is_set && new_bss == NULL && ext->new_bss_scan_retry >= 2) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d: new_bss BSSID not found after 2 scan attempts, "
                "clearing new_bss\n", __func__, __LINE__);
            memset(&ext->new_bss, 0, sizeof(bss_candidate_t));
            ext->new_bss_scan_retry = 0;
            new_bss_is_set = false; // Update flag after clearing
        }

        if (new_bss || last_connected_bss || temp) {
            if (new_bss) {
                candidate = new_bss;
                candidate->conn_retry_attempt = 1;
                candidate->conn_attempt = connection_attempt_wait;
                memset(&ext->new_bss, 0, sizeof(bss_candidate_t));
            } else if (last_connected_bss) {
                candidate = last_connected_bss;
                candidate->conn_retry_attempt = 1;
                candidate->conn_attempt = connection_attempt_wait;
                memset(&ext->last_connected_bss, 0, sizeof(bss_candidate_t));
            } else if (temp) {
                candidate = temp;
                candidate->conn_retry_attempt++;
            }
            found_at_least_one_candidate = true;
        }
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: assert - conn_state : %s\n", __func__, __LINE__,
            ext_conn_state_to_str(ext->conn_state));
        // should never reach here - function should only be called in the in_progress states
        assert(0);
    }

    if (found_at_least_one_candidate == true) {
        if (candidate != NULL) {
            if (convert_freq_band_to_radio_index(candidate->radio_freq_band, (int *)&radio_index) == RETURN_ERR) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid frequency band %d\n",
			    __func__, __LINE__, candidate->radio_freq_band);
                return;
            }
        } else {
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d: candidate param NULL\n", __func__, __LINE__);
            return;
        }
        vap_index = get_sta_vap_index_for_radio(svc->prop, radio_index);
        candidate_valid = true;
        if (candidate->radio_freq_band == WIFI_FREQUENCY_5_BAND ||
            candidate->radio_freq_band == WIFI_FREQUENCY_5L_BAND ||
            candidate->radio_freq_band == WIFI_FREQUENCY_5H_BAND) {
            mgr = (wifi_mgr_t *)get_wifimgr_obj();
            if (mgr == NULL) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to get wifi manager\n",
                    __func__, __LINE__);
                schedule_connect_sm(svc);
                return;
            }

            radio_params = get_wifidb_radio_map(radio_index);
            if (radio_params == NULL) {
                wifi_util_error_print(WIFI_CTRL,
                    "%s:%d: failed to get radio parameters for radio index %d\n",
                    __func__, __LINE__, radio_index);
                schedule_connect_sm(svc);
                return;
            }

            candidate_channel = 0;
            convert_freq_to_channel(candidate->external_ap.freq, &candidate_channel);
            if (candidate_channel < MIN_CHANNEL_5G || candidate_channel > MAX_CHANNEL_5G) {
                candidate_valid = false;
            } else {
                pthread_mutex_lock(&mgr->data_cache_lock);
                candidate_valid = !ext_channel_block_in_nop(radio_params,
                    candidate->radio_freq_band, candidate_channel,
                    candidate->external_ap.oper_chan_bw);
                pthread_mutex_unlock(&mgr->data_cache_lock);
            }
        }

        if (!candidate_valid) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d: rejecting backhaul candidate bssid:%s freq:%d; channel unavailable\n",
                __func__, __LINE__, to_mac_str(candidate->external_ap.bssid, bssid_str),
                candidate->external_ap.freq);

            if (ext->conn_state == connection_state_connection_to_nb_in_progress) {
                memset(&ext->new_bss, 0, sizeof(ext->new_bss));
                ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                    __LINE__);
            } else if (ext->conn_state == connection_state_connection_to_lcb_in_progress) {
                memset(&ext->last_connected_bss, 0, sizeof(ext->last_connected_bss));
                ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                    __LINE__);
            } else {
                candidate->conn_attempt = connection_attempt_failed;
                candidate->conn_retry_attempt = STA_MAX_CONNECT_ATTEMPT;
            }

            schedule_connect_sm(svc);
            return;
        }

        if (ctrl->rf_status_down == true) {
            hotspot_timing_target_detected();
        }
        wifi_util_info_print(WIFI_CTRL,"%s:%d connecting to ssid:%s bssid:%s rssi:%d frequency:%d on vap:%d radio:%d\n",
                    __func__, __LINE__, candidate->external_ap.ssid,
                    to_mac_str(candidate->external_ap.bssid, bssid_str), candidate->external_ap.rssi,
                    candidate->external_ap.freq, vap_index, radio_index);
        // wifi-telemetry print
        wifi_util_info_print(WIFI_CTRL,"%s:%d connecting to rssi:%d\n",
                    __func__, __LINE__, candidate->external_ap.rssi);
        // Set to disabled in order to detect state change on connection retry
        reset_sta_state(svc, vap_index);
        ext->conn_retry++;
        if (wifi_hal_connect(vap_index, &candidate->external_ap) == RETURN_ERR) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d sta connect failed for vap index: %d, "
                "retry after timeout\n", __func__, __LINE__, vap_index);
        }
        if (ext->ext_conn_status_ind_timeout_handler_id != 0) {
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d connect status timer is in progress, cancel\n",
                __func__, __LINE__);
            scheduler_cancel_timer_task(ctrl->sched, ext->ext_conn_status_ind_timeout_handler_id);
        }
        if (!(ctrl->rf_status_down) && !(ctrl->multiap_sta_enabled)) {
            scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_conn_status_ind_timeout_handler_id,
                process_ext_connect_event_timeout, svc, EXT_CONN_STATUS_IND_TIMEOUT, 1, FALSE);
        } else {
            scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_conn_status_ind_timeout_handler_id,
                process_ext_connect_event_timeout, svc, EXT_IGNITE_CONN_STATUS_IND_TIMEOUT, 1, FALSE);
        }
        apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_command, wifi_event_type_sta_connect_in_progress, candidate);
    } else {
        ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
        schedule_connect_sm(svc);
    }
}

int process_ext_connect_algorithm(vap_svc_t *svc)
{
    vap_svc_ext_t   *ext;
    ext = &svc->u.ext;

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d process connection state: %s\r\n", __func__, __LINE__,
        ext_conn_state_to_str(ext->conn_state));

    ext->ext_connect_algo_processor_id = 0;

    switch (ext->conn_state) {
        case connection_state_disconnected_steady:
            // Don't scan, don't attempt connection, just do nothing
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d disconnected steady state\n", __func__, __LINE__);
            break;
        case connection_state_disconnected_scan_list_none:
            ext_start_scan(svc);
            break;

        case connection_state_disconnected_scan_list_in_progress:
            ext_incomplete_scan_list(svc);
            break;

        case connection_state_disconnected_scan_list_all:
            ext_process_scan_list(svc);
            break;

        case connection_state_connection_in_progress:
        case connection_state_connection_to_lcb_in_progress:
        case connection_state_connection_to_nb_in_progress:
            ext_try_connecting(svc);
            break;

        case connection_state_connected:
            break;

        case connection_state_connected_wait_for_csa:
            ext_wait_for_csa(svc);
            break;

        case connection_state_connected_scan_list:
            ext_connected_scan(svc);
            break;

        case connection_state_disconnection_in_progress:
            ext_try_disconnecting(svc);
            break;

#ifdef UWM_EXT_WPS_SUPPORT
        case connection_state_set_wps_sta_mode_started:
            // Transition to set_wps_sta_mode state (do nothing, wait for state change)
            ext_set_conn_state(ext, connection_state_set_wps_sta_mode, __func__, __LINE__);
            break;

        case connection_state_set_wps_sta_mode:
            // Do nothing, wait for state change to set_wps_sta_mode_completed
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Waiting for WPS credentials in set_wps_sta_mode state\n", __func__, __LINE__);
            break;

        case connection_state_set_wps_sta_mode_completed:
            // Deinit and reinit wpa_supplicant, then set state to disconnected_scan_list_none
            {
                // Reinit the supplicant of the VAP that ran WPS, not the 2.4GHz STA that holds no credentials
                unsigned int vap_index = ext->wps_onboarding_vap_index;

                if (vap_index != 0) {
                    wifi_util_info_print(WIFI_CTRL, "%s:%d: Deinitializing and reinitializing wpa_supplicant for vap_index %d\n",
                        __func__, __LINE__, vap_index);
                    if (wifi_hal_sm_reinit(vap_index) == RETURN_OK) {
                        wifi_util_info_print(WIFI_CTRL, "%s:%d: Successfully reinitialized wpa_supplicant\n", __func__, __LINE__);
                    } else {
                        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to reinitialize wpa_supplicant\n", __func__, __LINE__);
                    }
                } else {
                    wifi_util_error_print(WIFI_CTRL, "%s:%d: No WPS onboarding STA VAP recorded\n", __func__, __LINE__);
                }

                ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
                schedule_connect_sm(svc);
            }
            break;
#endif
    }

    return 0;
}

int vap_svc_mesh_ext_disconnect(vap_svc_t *svc)
{
    uint8_t num_of_radios;
    unsigned int i, j;
    wifi_vap_info_map_t *vap_map = NULL;
    wifi_vap_info_t *vap;
    vap_svc_ext_t   *ext;

    ext = &svc->u.ext;

    if ((num_of_radios = getNumberRadios()) > MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_CTRL,"WIFI %s : Number of Radios %d exceeds supported %d Radios \n",__FUNCTION__, getNumberRadios(), MAX_NUM_RADIOS);
        return -1;
    }

    for (i = 0; i < num_of_radios; i++) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(i);
        if (vap_map == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:failed to get vap map for radio index: %d\n",__FUNCTION__, i);
            return -1;
        }

        for (j = 0; j < vap_map->num_vaps; j++) {
            if (vap_svc_is_mesh_ext(vap_map->vap_array[j].vap_index) == true) {
                vap = &vap_map->vap_array[j];
                if ((vap->vap_mode == wifi_vap_mode_sta) &&
                    (vap->u.sta_info.conn_status == wifi_connection_status_connected)) {
                    wifi_util_info_print(WIFI_CTRL, "%s:%d execute sta disconnect for "
                        "vap index: %d\n", __func__, __LINE__, vap->vap_index);
                    if (wifi_hal_disconnect(vap->vap_index) == RETURN_ERR) {
                        wifi_util_error_print(WIFI_CTRL, "%s:%d sta disconnect failed for "
                            "vap index: %d\n", __func__, __LINE__, vap->vap_index);
                    }
                    ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                        __LINE__);
                }
            }
        }
    }

    return 0;
}

int vap_svc_mesh_ext_start(vap_svc_t *svc, unsigned int radio_index, wifi_vap_info_map_t *map)
{
    vap_svc_ext_t *ext = &svc->u.ext;
    unsigned int i, num_of_radios;
#ifdef UWM_EXT_WPS_SUPPORT
    unsigned int wps_onboard_status = 0;
    unsigned int j, vap_index = 0;
    wifi_vap_info_map_t *vap_map = NULL;
    wifi_radio_operationParam_t *radio_params = NULL;
#endif

    wifi_util_info_print(WIFI_CTRL, "%s:%d mesh service start\n", __func__, __LINE__);

    if ((radio_index != WIFI_ALL_RADIO_INDICES) && (radio_index >= MAX_NUM_RADIOS)) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d failed to start mesh service: wrong radio index %d\n", __func__, __LINE__,
            radio_index);
        return -1;
    }

    if ((num_of_radios = getNumberRadios()) > MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d number of radios %d exceeds supported %d\n", __func__, __LINE__,
            num_of_radios, MAX_NUM_RADIOS);
        return -1;
    }

    if (ext->is_started == false) {
        // initialize all extender specific structures
        if (ext->candidates_list.scan_list != NULL) {
            free(ext->candidates_list.scan_list);
            ext->candidates_list.scan_list = NULL;
            ext->candidates_list.scan_count = 0;
        }
        memset(ext, 0, sizeof(vap_svc_ext_t));
    }

#ifdef UWM_EXT_WPS_SUPPORT
    /*
     * A specific 5 GHz mesh STA with no backhaul credentials starts in the WPS
     * onboarding state. WIFI_ALL_RADIO_INDICES has no single radio map, so that
     * path keeps the normal disconnected state and the per-radio start decides.
     */
    if (radio_index < MAX_NUM_RADIOS) {
        radio_params = get_wifidb_radio_map(radio_index);
    }
    if (radio_params != NULL && is_radio_band_5G(radio_params->band)) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(radio_index);
        if (vap_map != NULL) {
            for (j = 0; j < vap_map->num_vaps; j++) {
                wifi_util_info_print(WIFI_CTRL, "%s:%d Vap_name: %s Mesh status: %d vap_mode: %d valid_bh: %d\n", __FUNCTION__, __LINE__,
                    vap_map->vap_array[j].vap_name, vap_svc_is_mesh_ext(vap_map->vap_array[j].vap_index), vap_map->vap_array[j].vap_mode,
                        vap_map->vap_array[j].u.sta_info.valid_bh_credentials);
                if (vap_svc_is_mesh_ext(vap_map->vap_array[j].vap_index) == true &&
                    vap_map->vap_array[j].vap_mode == wifi_vap_mode_sta &&
                    vap_map->vap_array[j].u.sta_info.valid_bh_credentials == FALSE) {
                    wps_onboard_status = 1;
                    vap_index = vap_map->vap_array[j].vap_index;
                    wifi_util_info_print(WIFI_CTRL, "%s:%d WPS Onboarding required for vap_index: %d\n", __FUNCTION__, __LINE__, vap_index);
                    break;
                }
            }
        }
    }
#endif

    /* create STA vap's and install acl filters */
    for (i = 0; i < num_of_radios; i++) {
        if ((radio_index != WIFI_ALL_RADIO_INDICES) && (i != radio_index)) {
            continue;
        }
        if (!ext->is_vap_started[i]) {
            vap_svc_start(svc, i);
            ext->is_vap_started[i] = true;
        }
    }

    if (ext->is_started == false) {
#ifdef UWM_EXT_WPS_SUPPORT
        if (wps_onboard_status) {
            ext_set_conn_state(ext, connection_state_set_wps_sta_mode_started, __func__, __LINE__);
            wifi_util_info_print(WIFI_CTRL, "%s:%d: WPS onboarding required - valid_bh_credentials not set for STA vap_index %d\n",
                    __FUNCTION__, __LINE__, vap_index);
        } else
#endif
        {
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
        }
        schedule_connect_sm(svc);
        ext->is_started = true;
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d mesh service already started\n", __func__, __LINE__);
    }
    return 0;
}

int vap_svc_mesh_ext_clear_variable(vap_svc_t *svc)
{
    unsigned int  index = 0;
    unsigned char radio_index = 0;
    unsigned char num_of_radios = getNumberRadios();
    wifi_vap_info_map_t *map;

    for (radio_index = 0; radio_index < num_of_radios; radio_index++) {
        map = (wifi_vap_info_map_t *)get_wifidb_vap_map(radio_index);
        if (map == NULL) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d failed to get vap map for radio index: %d\n", __func__, __LINE__, radio_index);
            return -1;
        }
        for (index = 0; index < map->num_vaps; index++) {
            if (svc->is_my_fn(map->vap_array[index].vap_index) == true) {
                map->vap_array[index].u.sta_info.conn_status = wifi_connection_status_disabled;
                memset(map->vap_array[index].u.sta_info.bssid, 0, sizeof(mac_address_t));
            }
        }
    }
    return 0;
}

int vap_svc_mesh_ext_stop(vap_svc_t *svc, unsigned int radio_index, wifi_vap_info_map_t *map)
{
    vap_svc_ext_t *ext = &svc->u.ext;
    unsigned int i, num_of_radios;

    wifi_util_info_print(WIFI_CTRL, "%s:%d mesh service stop\n", __func__, __LINE__);

    if (ext->is_started) {
        vap_svc_mesh_ext_disconnect(svc);
        cancel_all_running_timer(svc);
        vap_svc_mesh_ext_clear_variable(svc);
        ext->is_started = false;
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d mesh service already stopped\n", __func__, __LINE__);
    }

    if ((radio_index != WIFI_ALL_RADIO_INDICES) && (radio_index >= MAX_NUM_RADIOS)) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d failed to stop mesh service: wrong radio index %d\n", __func__, __LINE__,
            radio_index);
        return -1;
    }

    if ((num_of_radios = getNumberRadios()) > MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d number of radios %d exceeds supported %d\n", __func__, __LINE__,
            num_of_radios, MAX_NUM_RADIOS);
        return -1;
    }

    for (i = 0; i < num_of_radios; i++) {
        if ((radio_index != WIFI_ALL_RADIO_INDICES) && (i != radio_index)) {
            continue;
        }
        if (ext->is_vap_started[i]) {
            vap_svc_stop(svc, i);
            ext->is_vap_started[i] = false;
        }
    }

    return 0;
}

static int process_ext_webconfig_set_data_sta_bssid(vap_svc_t *svc, void *arg)
{
    bss_candidate_t *candidate;
    vap_svc_ext_t *ext;
    wifi_ctrl_t *ctrl;
    char bssid_str[32];
    int band, channel, freq;
    unsigned int requested_channel;
    wifi_vap_info_t *vap_info = arg;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();

    ext = &svc->u.ext;
    ctrl = svc->ctrl;
    candidate = &ext->new_bss;
    requested_channel = ext->new_bss_channel;
    ext->new_bss_channel = 0;

    uint8_mac_to_string_mac(vap_info->u.sta_info.bssid, bssid_str);

    // Clear old bssid
    if (candidate->vap_index == vap_info->vap_index) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d clear old sta bssid for vap %s\n", __func__,
            __LINE__, vap_info->vap_name);
        memset(candidate, 0, sizeof(bss_candidate_t));
    }

    // Skip zero bssid and disabled vaps
    if (!is_bssid_valid(vap_info->u.sta_info.bssid) ||  (!vap_info->u.sta_info.enabled && !vap_info->u.sta_info.ignite_enabled)) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d skip sta bssid change event, vap: %s, bssid: %s, "
                "enabled: %d ignite-enable: %d\n", __func__, __LINE__, vap_info->vap_name, bssid_str,
                vap_info->u.sta_info.enabled, vap_info->u.sta_info.ignite_enabled);
        return 0;
    }

    // A scan-state replay of the previous parent must not replace a pending target.
    if (is_bssid_valid(candidate->external_ap.bssid) &&
        candidate->vap_index != vap_info->vap_index &&
        ext->connected_vap_index == vap_info->vap_index &&
        is_bssid_valid(ext->last_connected_bss.external_ap.bssid) &&
        memcmp(vap_info->u.sta_info.bssid, ext->last_connected_bss.external_ap.bssid,
            sizeof(bssid_t)) == 0 &&
        (ext->conn_state == connection_state_disconnection_in_progress ||
         ext->conn_state == connection_state_disconnected_scan_list_none ||
         ext->conn_state == connection_state_disconnected_scan_list_in_progress ||
         ext->conn_state == connection_state_disconnected_scan_list_all ||
         ext->conn_state == connection_state_connection_in_progress ||
         ext->conn_state == connection_state_connection_to_nb_in_progress)) {
        wifi_util_info_print(WIFI_CTRL,
            "%s:%d: parent_bssid_guard ignored last-connected BSSID from vap %s (%d); "
            "pending target vap %d, state %s\n",
            __func__, __LINE__, vap_info->vap_name, (int)vap_info->vap_index,
            (int)candidate->vap_index, ext_conn_state_to_str(ext->conn_state));
        return 0;
    }

    band = mgr->radio_config[vap_info->radio_index].oper.band;
    channel = mgr->radio_config[vap_info->radio_index].oper.channel;
    if (requested_channel != 0) {
        channel = requested_channel;
    }
    freq = convert_channel_to_freq(band, channel);
    if (freq == -1) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d failed to convert channel %d to frequency\n",
            __func__, __LINE__, channel);
        return -1;
    }

    ext->new_bss_delayed = false;
    ext->new_bss_on_channel = (requested_channel != 0);
    memset(candidate, 0, sizeof(bss_candidate_t));
    memcpy(candidate->external_ap.bssid, vap_info->u.sta_info.bssid, sizeof(bssid_t));
    strncpy(candidate->external_ap.ssid, get_vap_ssid(vap_info), sizeof(ssid_t) - 1);
    candidate->vap_index = vap_info->vap_index;
    candidate->external_ap.freq = freq;
    candidate->radio_freq_band = band;
    candidate->conn_attempt = connection_attempt_wait;
    candidate->conn_retry_attempt = 0;

    wifi_util_info_print(WIFI_CTRL, "%s:%d new sta bssid: %s, ssid: %s, channel: %d, "
        "freq: %d, band: %d connection state: %s\n", __func__, __LINE__, bssid_str,
        candidate->external_ap.ssid, channel, candidate->external_ap.freq,
        candidate->radio_freq_band, ext_conn_state_to_str(ext->conn_state));

        apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_command, wifi_event_type_new_bssid, ext);

    if (ext->conn_state == connection_state_connected_wait_for_csa &&
        ext->ext_csa_wait_timeout_handler_id != 0) {
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_csa_wait_timeout_handler_id);
        ext->ext_csa_wait_timeout_handler_id = 0;
    }

    if (ext->conn_state == connection_state_connected_scan_list &&
        ext->ext_connected_scan_result_timeout_handler_id != 0) {
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_connected_scan_result_timeout_handler_id);
        ext->ext_connected_scan_result_timeout_handler_id = 0;
    }

    if (ext->conn_state == connection_state_connection_in_progress ||
        ext->conn_state == connection_state_connection_to_lcb_in_progress ||
        ext->conn_state == connection_state_connection_to_nb_in_progress) {
        ext->new_bss_delayed = true;
        return 0;
    }

    // In disconnected / scanning states we only cache the provided BSSID in new_bss.
    // Do NOT change the current state here, because the state machine is already
    // progressing through scan -> connection_in_progress.
    // When entering connection_in_progress, ext_try_connecting() will prioritize new_bss.
    if (ext->conn_state == connection_state_disconnected_scan_list_none ||
        ext->conn_state == connection_state_disconnected_scan_list_in_progress ||
        ext->conn_state == connection_state_disconnected_scan_list_all ||
        ext->conn_state == connection_state_disconnection_in_progress) {
        return 0;
    }

    if (ext->ext_connect_algo_processor_id != 0) {
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_connect_algo_processor_id);
        ext->ext_connect_algo_processor_id = 0;
    }

    // If BSSID changed on the same band need to initiate disconnection before connection to avoid
    // HAL error. On different band try to connect to new BSSID before disconnection.
    // disconnect will be executed if new bssid is found in the scan results
    if (ext->connected_vap_index == vap_info->vap_index) {
        if (ext->conn_state != connection_state_connected_wait_for_csa) {
            ext->go_to_channel = channel;
        }
        ext_set_conn_state(ext, connection_state_connected_scan_list, __func__, __LINE__);
    } else {
        ext->is_radio_ignored = true;
        ext->ignored_radio_index = get_radio_index_for_vap_index(svc->prop,
            ext->connected_vap_index);
        ext->is_on_channel = true;
        ext->new_bss_delayed = true;
        ext_set_conn_state(ext, connection_state_disconnection_in_progress, __func__, __LINE__);
    }

    schedule_connect_sm(svc);

    return 0;
}

int vap_svc_mesh_ext_update(vap_svc_t *svc, unsigned int radio_index, wifi_vap_info_map_t *map,
    rdk_wifi_vap_info_t *rdk_vap_info)
{
    unsigned int i;
    wifi_vap_info_map_t *tgt_vap_map = NULL;
    vap_svc_ext_t *ext = &svc->u.ext;
    wifi_ctrl_t *ctrl = svc->ctrl;
    
    tgt_vap_map = (wifi_vap_info_map_t *) malloc( sizeof(wifi_vap_info_map_t) );
    if (tgt_vap_map == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d Failed to allocate memory.\n", __FUNCTION__,__LINE__);
        return -1;
    }
    
    for (i = 0; i < map->num_vaps; i++) {
        memset((unsigned char *)tgt_vap_map, 0, sizeof(wifi_vap_info_map_t));
        memcpy((unsigned char *)&tgt_vap_map->vap_array[0], (unsigned char *)&map->vap_array[i],
                    sizeof(wifi_vap_info_t));
        tgt_vap_map->num_vaps = 1;

        // avoid disabling mesh sta in extender mode
        if ((tgt_vap_map->vap_array[0].u.sta_info.enabled == false) && (tgt_vap_map->vap_array[0].u.sta_info.ignite_enabled == false) && (is_sta_enabled())) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d vap_index:%d skip disabling sta\n", __func__,
                    __LINE__, tgt_vap_map->vap_array[0].vap_index);
            tgt_vap_map->vap_array[0].u.sta_info.enabled = true;
        }

        if (wifi_hal_createVAP(radio_index, tgt_vap_map) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL,"%s: wifi vap create failure: radio_index:%d vap_index:%d\n",__FUNCTION__,
                                                radio_index, map->vap_array[i].vap_index);
            continue;
        }
        wifi_util_info_print(WIFI_CTRL,"%s: wifi vap create success: radio_index:%d vap_index:%d\n",__FUNCTION__,
                                                radio_index, map->vap_array[i].vap_index);
        memcpy((unsigned char *)&map->vap_array[i], (unsigned char *)&tgt_vap_map->vap_array[0],
                    sizeof(wifi_vap_info_t));
        get_wifidb_obj()->desc.update_wifi_vap_info_fn(getVAPName(map->vap_array[i].vap_index), &map->vap_array[i],
            &rdk_vap_info[i]);
        get_wifidb_obj()->desc.update_wifi_security_config_fn(getVAPName(map->vap_array[i].vap_index),
            &map->vap_array[i].u.sta_info.security);
        update_vap_hal_prop_bridge_name(svc, tgt_vap_map);
        wifi_util_info_print(WIFI_CTRL, "%s:%d RF-Status : %d Ignite-Enable : %d\n", __func__, __LINE__, ctrl->rf_status_down, map->vap_array[i].u.sta_info.ignite_enabled);
        publish_endpoint_enable();
        if ((ctrl->rf_status_down) || (ctrl->multiap_sta_enabled)) {
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                 __LINE__);
            wifi_util_info_print(WIFI_CTRL, "%s:%d sta is enabled starting the station vaps\n", __FUNCTION__, __LINE__);
            schedule_connect_sm(svc);
            ext->is_started = true;
        }
    }
    if (tgt_vap_map) {
       free(tgt_vap_map);
       tgt_vap_map = NULL;
    }
    return 0;
}

int process_ext_webconfig_set_data(vap_svc_t *svc, void *arg)
{
    wifi_radio_operationParam_t *radio_oper_param = (wifi_radio_operationParam_t *)arg;
    bss_candidate_t         *candidate;
    vap_svc_ext_t *ext = &svc->u.ext;
    unsigned int connected_radio_index = 0;

    if (radio_oper_param == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d NULL Pointer\n", __func__, __LINE__);
        return 0;
    }

    if (ext->conn_state == connection_state_connected) {
        candidate = &ext->last_connected_bss;
        if (candidate == NULL) {
            wifi_util_dbg_print(WIFI_CTRL,"%s:%d last_connected_bss is NULL \n", __func__, __LINE__);
            return 0;
        }
    } else {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d Not in connected state no need to process event\n", __func__, __LINE__);
        return 0;
    }

    if (convert_freq_band_to_radio_index(candidate->radio_freq_band, (int *)&connected_radio_index) == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid frequency band %d\n", __func__, __LINE__, candidate->radio_freq_band);
        return 0;
    }
    ext->go_to_channel = radio_oper_param->channel;
    ext->go_to_channel_width = radio_oper_param->channelWidth;
    ext_set_conn_state(ext, connection_state_connected_wait_for_csa, __func__, __LINE__);

    wifi_util_info_print(WIFI_CTRL, "%s:%d wait csa for channel: %u width: %u radio: %u\n",
        __func__, __LINE__, ext->go_to_channel, ext->go_to_channel_width, connected_radio_index);
    ext->channel_change_pending_map |= 1 << ext->connected_vap_index;

    schedule_connect_sm(svc);
    return 0;
}

static void process_ext_trigger_disconnection(vap_svc_t *svc, void *arg)
{
    int radio_index;
    unsigned int disconnection_type;
    wifi_ctrl_t *ctrl = svc->ctrl;
    vap_svc_ext_t *ext = &svc->u.ext;

    if (arg == NULL) {
        return;
    }

    disconnection_type = *(unsigned int *)arg;
    if (disconnection_type == EXT_DISCONNECTION_NO_ACTION) {
        return;
    }

    if (ext->conn_state != connection_state_connected) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d ignore disconnection event due to "
            "connection state: %s\n", __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));
        return;
    }

    apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_command, wifi_event_type_trigger_disconnection_analytics, ext);

    radio_index = get_radio_index_for_vap_index(svc->prop, ext->connected_vap_index);
    if (radio_index == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to get radio index for vap_index: %d\n",
            __func__, __LINE__, ext->connected_vap_index);
        return;
    }

    if (disconnection_type == EXT_DISCONNECTION_DISCONNECT_AND_IGNORE_RADIO) {
        ext->is_radio_ignored = true;
        ext->ignored_radio_index = radio_index;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d execute sta disconnect for vap index: %d, "
        "ignore radio on scan: %s\n", __func__, __LINE__, ext->connected_vap_index,
        ext->is_radio_ignored ? "true" : "false");

    ext->disconn_retry++;
    if (wifi_hal_disconnect(ext->connected_vap_index) == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d sta disconnect failed for vap index: %d, "
            "retry after timeout\n", __func__, __LINE__, ext->connected_vap_index);
    }

    scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_trigger_disconnection_timeout_handler_id,
        process_trigger_disconnection_event_timeout, svc, EXT_DISCONNECTION_IND_TIMEOUT, 1, FALSE);
}

int process_ext_exec_timeout(vap_svc_t *svc, void *arg)
{
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d exec timeout\n", __func__, __LINE__);

    schedule_connect_sm(svc);

    return 0;
}

int scan_result_wait_timeout(vap_svc_t *svc)
{
    vap_svc_ext_t *ext = &svc->u.ext;
    wifi_ctrl_t *ctrl = svc->ctrl;
    ext->ext_scan_result_wait_timeout_handler_id = 0;

    if (ext->conn_state == connection_state_disconnected_scan_list_in_progress) {
         wifi_util_dbg_print(WIFI_CTRL,"%s:%d - received only %u radio scan results\r\n", __func__,
            __LINE__, ext->scanned_radios);
     if ((ctrl->rf_status_down == true) && (ext->ranked_count == 0 )) {
             wifi_util_info_print(WIFI_CTRL, "%s:%d:Retrigger scan\n", __func__, __LINE__);
             ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
         } else {
             wifi_util_info_print(WIFI_CTRL, "%s:%d:Setting connection_state_disconnected_scan_list_all\n", __func__, __LINE__);

             ext_set_conn_state(ext, connection_state_disconnected_scan_list_all, __func__, __LINE__);
    }
    ext->scanned_radios = 0;
        schedule_connect_sm(svc);
    }
    return 0;
}

void process_ext_connected_scan_results(vap_svc_t *svc, void *arg)
{
    if ((svc == NULL) || (arg == NULL)){
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d NULL Pointer \n", __func__, __LINE__);
        return;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Enter\n", __func__, __LINE__);
    
    unsigned int i = 0, num = 0, band = 0, channel = 0;
    vap_svc_ext_t *ext;
    wifi_ctrl_t *ctrl;
    scan_results_t *results;
    wifi_bss_info_t *bss;
    wifi_bss_info_t *tmp_bss;
    bss_candidate_t *scan_list;
    bool found_candidate = false;
    
    results = (scan_results_t*)arg;
    ctrl = svc->ctrl;
    ext = &svc->u.ext;

    num = results->num;
    bss = results->bss;

    // A BSSID requested with its channel is looked for in the results of the radio of the STA only
    if (ext_new_bss_pending(ext) &&
        results->radio_index != (unsigned int)get_radio_index_for_vap_index(svc->prop, ext->connected_vap_index)) {
        return;
    }

    if (ext->ext_connected_scan_result_timeout_handler_id != 0) {
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_connected_scan_result_timeout_handler_id);
        ext->ext_connected_scan_result_timeout_handler_id = 0;
    }

    if ((num == 0) || (bss == NULL)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d No AP in the go to channel \n", __func__, __LINE__);
        ext_new_bss_not_found(svc);
        ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
        schedule_connect_sm(svc);
        return;
    }
    
    tmp_bss = bss;
    convert_radio_index_to_freq_band(svc->prop, results->radio_index, (int *)&band);
    if ((ext->candidates_list.scan_list == NULL) && num) {
        ext->candidates_list.scan_list = (bss_candidate_t *) malloc(num * sizeof(bss_candidate_t));
        scan_list = ext->candidates_list.scan_list;
        ext->candidates_list.scan_count = num;
    } else  {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d NULL scan list should not reach this condition\n", __func__, __LINE__);
        ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
        schedule_connect_sm(svc);
        return;
    }

    for (i = 0; (i < num) && (tmp_bss != NULL) ; i++) {
        convert_freq_to_channel(tmp_bss->freq, (unsigned char *) &channel);
        if (channel == ext->go_to_channel)
        {
            found_candidate =  true;
            memcpy(&scan_list->external_ap, tmp_bss, sizeof(wifi_bss_info_t));
            scan_list->conn_attempt = connection_attempt_wait;
            scan_list->conn_retry_attempt = 0;
            scan_list->radio_freq_band = band;
            scan_list++;
        }
        tmp_bss++;
    }
     
    // Keep the current link when a BSSID requested with its channel is not there
    if (ext_new_bss_pending(ext) && !ext_new_bss_in_results(ext, results)) {
        ext_new_bss_not_found(svc);
        found_candidate = false;
    }

    if (found_candidate) {
        ext_set_conn_state(ext, connection_state_disconnection_in_progress, __func__, __LINE__);
    } else {
        ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
    }
    schedule_connect_sm(svc);
}

int process_ext_scan_results(vap_svc_t *svc, void *arg)
{
    wifi_bss_info_t *bss;
    wifi_bss_info_t *tmp_bss;
    unsigned int i, num = 0;
    scan_results_t *results;
    bss_candidate_t *scan_list;
    unsigned int band = 0;
    mac_addr_str_t bssid_str;
    vap_svc_ext_t *ext;
    wifi_ctrl_t *ctrl;
    ssid_t sta_ssid;
    char tmp[MAX_STR_LEN] = { 0 };
    char buff[MAX_BUFF_LEN] = { 0 };
    char target_metrics_buf[MAX_TELEMETRY_BUFF_LEN] = {0};
    char telemetry_buf[MAX_TELEMETRY_BUFF_LEN] = {0};

    ctrl = svc->ctrl;
    ext = &svc->u.ext;
    results = (scan_results_t *)arg;
    bss = results->bss;
    num = results->num;

    tmp_bss = bss;

    if (ext->conn_state == connection_state_connected_scan_list) {
        process_ext_connected_scan_results(svc, arg);
        return 0;
    }

    if (ext->conn_state >= connection_state_disconnected_scan_list_all) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Received scan resuts when already have result or connection in progress, should not happen\n",
                        __FUNCTION__,__LINE__);
        return 0;
    }

    if (get_sta_ssid_from_radio_config_by_radio_index(results->radio_index, sta_ssid)) {
        // Didn't find a STA for this radio index
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d Received scan resuts but couldn't find STA for radio index: %d\n", __FUNCTION__,
            __LINE__, results->radio_index);
        return 0;
    }
    if (strlen(sta_ssid) == 0) {
        // SSID is wildcard SSID.
        //  We cannot possibly know the password for whichever network is closest so ignore
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d Recieved scan results for station with wildcard SSID (%d). Ignoring...\n",
            __FUNCTION__, __LINE__, results->radio_index);
        return 0;
    }

    convert_radio_index_to_freq_band(svc->prop, results->radio_index, (int *)&band);
    if (ext->ext_scan_result_timeout_handler_id != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d - cancel wifi start scan timer\r\n", __func__, __LINE__);
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_scan_result_timeout_handler_id);
        ext->ext_scan_result_timeout_handler_id = 0;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d Extender Mode radio:%u, num of scan results:%d,"
        " connection state:%s\n", __FUNCTION__,__LINE__, results->radio_index, num,
        ext_conn_state_to_str(ext->conn_state));

    if (ctrl->rf_status_down == true) {
	    static char *event_names[] = {
		    "WIFI_IGNITE_ELIGIBLE_TARGET_2G",
		    "WIFI_IGNITE_ELIGIBLE_TARGET_5G",
		    "WIFI_IGNITE_ELIGIBLE_TARGET_6G"
	    };
        get_formatted_time(tmp);
	    if (results->radio_index < MAX_NUM_RADIOS) {
		    snprintf(buff, MAX_BUFF_LEN, "%s %s:%u\n", tmp, event_names[results->radio_index], num);
		    write_to_file(wifi_health_log,buff);
            wifi_util_info_print(WIFI_CTRL, "%s:%d telemetry val : %s\n", __func__, __LINE__, buff);
		    get_stubs_descriptor()->t2_event_d_fn(event_names[results->radio_index], num);
	    } else {
		    wifi_util_error_print(WIFI_CTRL, "%s %d Unsupported Radio index %u\n", __func__, __LINE__, results->radio_index);
	    }
	    if (num != 0 ) {
	        memset(tmp, '\0', sizeof(tmp));
	        get_formatted_time(tmp);
	        snprintf(target_metrics_buf, MAX_TELEMETRY_BUFF_LEN, "%s WIFI_IGNITE_ELIGIBLE_TARGET_METRICS:", tmp);
	    }
    }

    if ((ext->candidates_list.scan_list == NULL) && num) {
        ext->candidates_list.scan_list = (bss_candidate_t *) malloc(num * sizeof(bss_candidate_t));
        scan_list = ext->candidates_list.scan_list;
        ext->candidates_list.scan_count = num;
    } else if (num) {
        ext->candidates_list.scan_list = (bss_candidate_t *) realloc(ext->candidates_list.scan_list,
                    ((num + ext->candidates_list.scan_count) * sizeof(bss_candidate_t)));
        scan_list = ext->candidates_list.scan_list + ext->candidates_list.scan_count;
        ext->candidates_list.scan_count += num;
    }

    for (i = 0; i < num; i++) {
        memcpy(&scan_list->external_ap, tmp_bss, sizeof(wifi_bss_info_t));
        scan_list->conn_attempt = connection_attempt_wait;
        scan_list->conn_retry_attempt = 0;
        scan_list->radio_freq_band = band;
        if (ctrl->rf_status_down == true) {
            char delimiter = (i + 1) < num ? ';' : ' ';
            
            snprintf(buff, MAX_BUFF_LEN, "%s,%d,%d,%d,%d%c",
                to_mac_str(tmp_bss->bssid, bssid_str),
                tmp_bss->freq,
                tmp_bss->rssi,
                tmp_bss->snr,
                tmp_bss->chan_utilization,
                delimiter);

            safe_strcat(telemetry_buf, MAX_TELEMETRY_BUFF_LEN, buff);
        }

        wifi_util_info_print(WIFI_CTRL, "%s:%d: AP with ssid:%s, bssid:%s, rssi:%d, freq:%d\n",
            __func__, __LINE__, scan_list->external_ap.ssid,
            to_mac_str(scan_list->external_ap.bssid, bssid_str), scan_list->external_ap.rssi,
            scan_list->external_ap.freq);
        tmp_bss++;
        scan_list++;
    }

    if ((ctrl->rf_status_down == true) && (num != 0)) {
        safe_strcat(telemetry_buf, MAX_TELEMETRY_BUFF_LEN, "\n");
        safe_strcat(target_metrics_buf, MAX_TELEMETRY_BUFF_LEN, telemetry_buf);
        write_to_file(wifi_health_log, target_metrics_buf);
        get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_ELIGIBLE_TARGET_METRICS", telemetry_buf);
    }

    if (ext->candidates_list.scan_list && (ext->candidates_list.scan_count > 0)) {
        if (ctrl->rf_status_down == false) {
            sort_bss_results_by_rssi(ext->candidates_list.scan_list, 0,
                ext->candidates_list.scan_count - 1);
        } else {
            ext->ranked_count = sort_bss_results_by_ranking(ext->candidates_list.scan_list,
                ext->candidates_list.scan_count);
            ext->candidates_list.scan_count = ext->ranked_count;
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d: rank-count : %d scan-count : %d\n", __func__,
                __LINE__, ext->ranked_count, ext->candidates_list.scan_count);
        }
    }

    if (ext->ext_scan_result_wait_timeout_handler_id != 0) {
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_scan_result_wait_timeout_handler_id);
        ext->ext_scan_result_wait_timeout_handler_id = 0;
    }

    ext->scanned_radios++;
    if (ext->scanned_radios >= getNumberRadios()) {
        if ((ctrl->rf_status_down == true) && (ext->ranked_count == 0 )) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d:Retrigger scan\n", __func__, __LINE__);
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
        } else {
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_all, __func__, __LINE__);
            ext->scanned_radios = 0;
        }
        schedule_connect_sm(svc);
    } else {
        ext_set_conn_state(ext, connection_state_disconnected_scan_list_in_progress, __func__,
                __LINE__);
        scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_scan_result_wait_timeout_handler_id,
                scan_result_wait_timeout, svc,
                EXT_SCAN_RESULT_WAIT_TIMEOUT, 1, FALSE);
    }

    return 0;
}

static bool is_connected_to_bssid(vap_svc_ext_t *ext)
{
    unsigned int i, j;
    wifi_vap_info_map_t *vap_map;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();

    for (i = 0; i < getNumberRadios(); i++) {
        vap_map = &mgr->radio_config[i].vaps.vap_map;
        for (j = 0; j < vap_map->num_vaps; j++) {
            wifi_vap_info_t *vap_info = &vap_map->vap_array[j];
            if (vap_svc_is_mesh_ext(vap_info->vap_index) &&
                    vap_info->vap_index == ext->connected_vap_index &&
                    vap_info->u.sta_info.conn_status == wifi_connection_status_connected) {
                return true;
            }
        }
    }

    return false;
}

// Channel change for connected STA may fail therefore need to re-apply it on disconnection.
// For example, STA is connected to 2.4 GHz. Optimization for extender is 1->11, 2.4 Ghz->5 Ghz.
// Gateway is left on channel 1 so extender will not receive CSA. One the other hand,
// driver cannot apply new channel while STA is connected.
static int apply_pending_channel_change(vap_svc_t *svc, int vap_index)
{
    int ret, radio_index;
    wifi_radio_operationParam_t *radio_params = NULL, *temp_radio_params = NULL;
    vap_svc_ext_t *ext = &svc->u.ext;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();

    if ((ext->channel_change_pending_map & (1 << vap_index)) == 0) {
        return RETURN_OK;
    }
    ext->channel_change_pending_map &= ~(1 << vap_index);

    radio_index = get_radio_index_for_vap_index(svc->prop, vap_index);
    if (radio_index == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to get radio index for vap_index: %d\n",
            __func__, __LINE__, vap_index);
        return RETURN_ERR;
    }

    radio_params = get_wifidb_radio_map(radio_index);
    if (radio_params == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to get radio params for radio index: %d\n",
            __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d: change channel: %d radio index: %d\n", __func__,
        __LINE__, ext->go_to_channel, radio_index);

    temp_radio_params = (wifi_radio_operationParam_t *)malloc(sizeof(wifi_radio_operationParam_t));
    if (temp_radio_params == NULL) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: Failed to allocate memory\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    // make a copy so actual radio parameters are updated by channel change callback
    pthread_mutex_lock(&mgr->data_cache_lock);
    memcpy(temp_radio_params, radio_params, sizeof(wifi_radio_operationParam_t));
    pthread_mutex_unlock(&mgr->data_cache_lock);

    temp_radio_params->channel = ext->go_to_channel;
    temp_radio_params->channelWidth = ext->go_to_channel_width;
    ret = wifi_hal_setRadioOperatingParameters(radio_index, temp_radio_params);
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to set channel %d for radio index: %d\n",
            __func__, __LINE__, radio_params->channel, radio_index);
        free(temp_radio_params);
        temp_radio_params = NULL;
        return RETURN_ERR;
    }

    free(temp_radio_params);
    temp_radio_params = NULL;
    return RETURN_OK;
}

int process_ext_sta_conn_status(vap_svc_t *svc, void *arg)
{
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_vap_info_map_t *vap_map;
    wifi_vap_info_t *temp_vap_info = NULL;
    rdk_sta_data_t *sta_data = (rdk_sta_data_t *)arg;
    vap_svc_ext_t *ext;
    wifi_ctrl_t *ctrl;
    bss_candidate_t *candidate = NULL;
    bool found_candidate = false, send_event = false;
    unsigned int i = 0, j = 0;
    int index;
    char cmd[MAX_STR_LEN] = {0};
    wifi_radio_operationParam_t *radio_params = NULL;
    wifi_radio_feature_param_t *radio_feat = NULL;
    raw_data_t data;
    bus_error_t rc;
    wifi_sta_conn_info_t sta_conn_info;
    char name[64] = {'\0'};
    char *bridge_name = "brww0";
    char *bssid_mac_str = NULL;
    int ret = 0;
    char tmp[MAX_STR_LEN] = {0};
    ctrl = svc->ctrl;
    ext = &svc->u.ext;

    ext->conn_retry = 0;
    if (ext->ext_conn_status_ind_timeout_handler_id != 0) {
        scheduler_cancel_timer_task(ctrl->sched, ext->ext_conn_status_ind_timeout_handler_id);
        ext->ext_conn_status_ind_timeout_handler_id = 0;
    }

    /* first update the internal cache */
    index = get_radio_index_for_vap_index(svc->prop, sta_data->stats.vap_index);
    if (index == RETURN_ERR)
        return RETURN_ERR;
    wifi_util_info_print(WIFI_CTRL,"%s:%d - radio index %d, VAP index %d connect_status : %s\n",
        __func__, __LINE__, index, sta_data->stats.vap_index,
        ext_conn_status_to_str(sta_data->stats.connect_status));
    vap_map = &mgr->radio_config[index].vaps.vap_map;

    for (i = 0; i < vap_map->num_vaps; i++) {
        if (vap_map->vap_array[i].vap_index == sta_data->stats.vap_index) {
            if (vap_map->vap_array[i].u.sta_info.conn_status != sta_data->stats.connect_status) {
                // send bus connect indication
                send_event = true;
            }
            temp_vap_info = &vap_map->vap_array[i];
            temp_vap_info->u.sta_info.mld_info = sta_data->stats.mld_info;
            if (temp_vap_info->u.sta_info.conn_status == sta_data->stats.connect_status &&
                memcmp(temp_vap_info->u.sta_info.bssid, sta_data->bss_info.bssid, sizeof(bssid_t)) == 0) {
                wifi_util_info_print(WIFI_CTRL, "%s:%d: received duplicated wifi_event_hal_sta_conn_status event\n", __func__, __LINE__);
                return 0;
            }
            temp_vap_info->u.sta_info.conn_status = sta_data->stats.connect_status;
            memset(temp_vap_info->u.sta_info.bssid, 0, sizeof(bssid_t));

            // Avoid releasing IP on connected interface when disconnect is received on another.
            // Mesh agent supports one DHCP client for all sta interfaces so when it receives any
            // disconnection event it will release IP.
            if (temp_vap_info->u.sta_info.conn_status != wifi_connection_status_connected &&
                    temp_vap_info->vap_index != ext->connected_vap_index) {
                send_event = false;
            }
            break;
        }
    }

    if (temp_vap_info == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: temp_vap_info is NULL \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (sta_data->stats.connect_status == wifi_connection_status_connected) {
        if ((ext->conn_state == connection_state_connection_in_progress) ||
            (ext->conn_state == connection_state_connection_to_lcb_in_progress) ||
            (ext->conn_state == connection_state_connection_to_nb_in_progress)) {
            int radio_freq_band = 0;
            // copy the bss info to lcb
            memset(&ext->last_connected_bss, 0, sizeof(bss_candidate_t));
            memcpy(&ext->last_connected_bss.external_ap, &sta_data->bss_info, sizeof(wifi_bss_info_t));
            ext->connected_vap_index = sta_data->stats.vap_index;

            if (!ext->new_bss_delayed) {
                // clear new bssid since it is not used for reconnection
                memset(&ext->new_bss, 0, sizeof(bss_candidate_t));
            }
            convert_radio_index_to_freq_band(svc->prop, index, &radio_freq_band);
            ext->last_connected_bss.radio_freq_band = (wifi_freq_bands_t)radio_freq_band;
            wifi_util_dbg_print(WIFI_CTRL,"%s:%d - connected radio_band:%d\r\n", __func__, __LINE__, ext->last_connected_bss.radio_freq_band);

            // copy the bss bssid info to global chache
            memcpy (temp_vap_info->u.sta_info.bssid, sta_data->bss_info.bssid, sizeof(temp_vap_info->u.sta_info.bssid));

            // change the state
            ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
            if (ctrl->rf_status_down == true) {
                char mac_str[32] = { '\0' };
                char bssid_str[MAC_ADDR_STR_LEN] = {'\0'};
                uint8_mac_to_string_mac(temp_vap_info->u.sta_info.mac, mac_str);
                uint8_mac_to_string_mac(temp_vap_info->u.sta_info.bssid, bssid_str);
                wifi_util_dbg_print(WIFI_CTRL,
                    "%s:%d Bridge:%s  Using MAC-Str:%s MAC : %02x:%02x:%02x:%02x:%02x:%02x\n",
                    __func__, __LINE__, bridge_name, mac_str, temp_vap_info->u.sta_info.mac[0],
                    temp_vap_info->u.sta_info.mac[1], temp_vap_info->u.sta_info.mac[2],
                    temp_vap_info->u.sta_info.mac[3], temp_vap_info->u.sta_info.mac[4],
                    temp_vap_info->u.sta_info.mac[5]);
                snprintf(cmd, sizeof(cmd), "ovs-vsctl set bridge %s other-config:hwaddr=%s",
                    bridge_name, mac_str);
                ret = get_stubs_descriptor()->v_secure_system_fn(cmd);
                if (ret != 0) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d Failed to set bridge MAC, ret=%d\n", __func__, __LINE__, ret);
                } else {
                    wifi_util_dbg_print(WIFI_CTRL,
                        "%s:%d Successfully set bridge MAC to %s\n", __func__, __LINE__,
                        mac_str);
                }
                snprintf(cmd, sizeof(cmd), "ip link set dev %s up", bridge_name);
                wifi_util_dbg_print(WIFI_CTRL,"%s:%d cmd : %s\n",__func__,__LINE__, cmd);
                get_stubs_descriptor()->v_secure_system_fn(cmd);
                hotspot_timing_connected(ext->connected_vap_index, bssid_str);
                rc = publish_endpoint_status(ctrl, sta_data->stats.connect_status);
                memset(tmp, 0, sizeof(tmp));
                get_formatted_time(tmp);
                if (rc != bus_error_success) {
                    write_to_file(wifi_health_log, "\n%s WIFI_IGNITE_CONN_PUBLISH:False\n", tmp);
                    get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_CONN_PUBLISH", "False");
                    wifi_util_error_print(WIFI_CTRL,
                        "IGNITE_RF_DOWN: Failed to publish connect status to WM\n");
                } else {
                    write_to_file(wifi_health_log, "\n%s WIFI_IGNITE_CONN_PUBLISH:True\n", tmp);
                    get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_CONN_PUBLISH", "True");
                    wifi_util_info_print(WIFI_CTRL,
                        "IGNITE_RF_DOWN: Connect status sent successfully to the WM\n");
                }
                bssid_mac_str = (char *)malloc(MAC_ADDR_STR_LEN);
                if (bssid_mac_str != NULL) {
                    memset(bssid_mac_str, '\0', MAC_ADDR_STR_LEN);
                    uint8_mac_to_string_mac(temp_vap_info->u.sta_info.bssid, bssid_mac_str);
                    wifi_util_dbg_print(WIFI_CTRL, "%s:%d bssid mac=%s\n", __func__, __LINE__,
                        bssid_mac_str);
                    apps_mgr_link_quality_event(&ctrl->apps_mgr, wifi_event_type_exec,
                        wifi_event_exec_register_station, bssid_mac_str, MAC_ADDR_STR_LEN);
                }
            }
        /* Self heal to check if the connected interface received valid ip after a timeout if not trigger a reconnection */

            if (ext->ext_udhcp_ip_check_id != 0) {
                scheduler_cancel_timer_task(ctrl->sched, ext->ext_udhcp_ip_check_id);
                ext->ext_udhcp_ip_check_id = 0;
            }

            if (ext->ext_udhcp_disconnect_event_timeout_handler_id != 0) {
                scheduler_cancel_timer_task(ctrl->sched,  ext->ext_udhcp_disconnect_event_timeout_handler_id);
                ext->ext_udhcp_disconnect_event_timeout_handler_id = 0;
            }

            if (ext->ext_trigger_disconnection_timeout_handler_id != 0) {
                scheduler_cancel_timer_task(ctrl->sched, ext->ext_trigger_disconnection_timeout_handler_id);
                ext->ext_trigger_disconnection_timeout_handler_id = 0;
            }

            if ((ctrl->network_mode != rdk_dev_mode_type_em_node) && !(ctrl->multiap_sta_enabled)) {
                scheduler_add_timer_task(ctrl->sched, FALSE, &ext->ext_udhcp_ip_check_id,
                    process_udhcp_ip_check, svc, EXT_UDHCP_IP_CHECK_INTERVAL, EXT_UDHCP_IP_CHECK_NUM + 1, FALSE);
            }

            /* Make Self Heal Timeout to flase once connected */
            ext->selfheal_status = false;

            radio_feat = (wifi_radio_feature_param_t *)get_wifidb_radio_feat_map(index);
            radio_params = (wifi_radio_operationParam_t *)get_wifidb_radio_map(index);
            if (radio_params != NULL) {
                if ((radio_params->channel != sta_data->stats.channel) || (radio_params->channelWidth != sta_data->stats.channelWidth)) {
                    pthread_mutex_lock(&mgr->data_cache_lock);
                    radio_params->channel = sta_data->stats.channel;
                    radio_params->channelWidth = sta_data->stats.channelWidth;
                    radio_params->operatingClass = sta_data->stats.op_class;
                    pthread_mutex_unlock(&mgr->data_cache_lock);

                    mgr->ctrl.webconfig_state |= ctrl_webconfig_state_radio_cfg_rsp_pending;
                    start_wifi_sched_timer(index, ctrl, wifi_radio_sched);
                    update_wifi_radio_config(index, radio_params, radio_feat);
                }
            }

        }
        if (ext->conn_state == connection_state_connected) {
            //After moving to connected state, check if there is another sta interface in connected state.
            for (i = 0; i < getNumberRadios(); i++) {
                vap_map = &mgr->radio_config[i].vaps.vap_map;
                for (j = 0; j< vap_map->num_vaps; j++) {
                    //Check for the station vaps and connect_status
                    if ((vap_svc_is_mesh_ext(vap_map->vap_array[j].vap_index) == true) &&
                            (vap_map->vap_array[j].vap_index != temp_vap_info->vap_index) &&
                            (vap_map->vap_array[j].u.sta_info.conn_status == wifi_connection_status_connected)) {
                        //Send the disconnect for the other station vap_index
                        wifi_util_info_print(WIFI_CTRL, "%s:%d more than one sta associated, "
                            "execute sta disconnect for vap index: %d\n", __func__, __LINE__,
                            vap_map->vap_array[j].vap_index);
                        if (wifi_hal_disconnect(vap_map->vap_array[j].vap_index) == RETURN_ERR) {
                            wifi_util_error_print(WIFI_CTRL, "%s:%d sta disconnect failed for "
                                "vap index: %d\n", __func__, __LINE__,
                                vap_map->vap_array[j].vap_index);
                        }
                        break;
                    }
                }
            }
        }
    } else if (sta_data->stats.connect_status == wifi_connection_status_ap_not_found || sta_data->stats.connect_status == wifi_connection_status_disconnected) {
        apply_pending_channel_change(svc, sta_data->stats.vap_index);

        if (ctrl->rf_status_down) {
            bssid_mac_str = (char *)malloc(MAC_ADDR_STR_LEN);
            if (bssid_mac_str != NULL) {
                memset(bssid_mac_str, '\0', MAC_ADDR_STR_LEN);
                uint8_mac_to_string_mac(sta_data->bss_info.bssid, bssid_mac_str);
                wifi_util_dbg_print(WIFI_CTRL, "%s:%d bssid mac=%s\n", __func__, __LINE__,
                    bssid_mac_str);
                apps_mgr_link_quality_event(&ctrl->apps_mgr, wifi_event_type_exec,
                    wifi_event_exec_unregister_station, bssid_mac_str, MAC_ADDR_STR_LEN);
            }
        }

        if (ext->conn_state == connection_state_connected &&
            ext->connected_vap_index != sta_data->stats.vap_index) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d: vap index %d is connected and received "
                "disconnection event on vap index %d\n", __func__, __LINE__,
                ext->connected_vap_index, sta_data->stats.vap_index);
            return 0;
        }

        if (ext->ext_udhcp_ip_check_id != 0) {
            scheduler_cancel_timer_task(ctrl->sched, ext->ext_udhcp_ip_check_id);
            ext->ext_udhcp_ip_check_id = 0;
        }

        ext->disconn_retry = 0;
        if (ext->ext_udhcp_disconnect_event_timeout_handler_id != 0) {
            scheduler_cancel_timer_task(ctrl->sched,
                ext->ext_udhcp_disconnect_event_timeout_handler_id);
            ext->ext_udhcp_disconnect_event_timeout_handler_id = 0;
        }

        if (ext->ext_trigger_disconnection_timeout_handler_id != 0) {
            scheduler_cancel_timer_task(ctrl->sched,
                ext->ext_trigger_disconnection_timeout_handler_id);
            ext->ext_trigger_disconnection_timeout_handler_id = 0;
        }

        if (ext->ext_disconnection_event_timeout_handler_id != 0) {
            scheduler_cancel_timer_task(ctrl->sched,
                ext->ext_disconnection_event_timeout_handler_id);
            ext->ext_disconnection_event_timeout_handler_id = 0;
        }

        if (ctrl->rf_status_down == true) {
            rc = 0;
            hotspot_timing_disconnected();
            rc = publish_endpoint_status(ctrl, sta_data->stats.connect_status);
            memset(tmp, 0, sizeof(tmp));
            get_formatted_time(tmp);
            if (rc != bus_error_success) {
                write_to_file(wifi_health_log, "\n%s WIFI_IGNITE_DISCONN_PUBLISH:False\n", tmp);
                get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_DISCONN_PUBLISH", "False");
                wifi_util_error_print(WIFI_CTRL,
                    "IGNITE_RF_DOWN: Failed to publish disconnect status to WM\n");
            } else {
                write_to_file(wifi_health_log, "\n%s WIFI_IGNITE_DISCONN_PUBLISH:True\n", tmp);
                get_stubs_descriptor()->t2_event_s_fn("WIFI_IGNITE_DISCONN_PUBLISH", "True");
                wifi_util_info_print(WIFI_CTRL,
                    "IGNITE_RF_DOWN: Disconnect status sent successfully to the WM\n");
            }
        }
        if (ext->conn_state == connection_state_connection_to_nb_in_progress) {
            candidate = &ext->new_bss;
            found_candidate = true;
        } else if (ext->conn_state == connection_state_connection_to_lcb_in_progress) {

            if (ext->is_radio_ignored == true) {
                candidate = NULL;
                found_candidate = false;
                ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                    __LINE__);
            } else {
                candidate = &ext->last_connected_bss;
                found_candidate = true;
                ext_set_conn_state(ext, connection_state_connection_to_lcb_in_progress, __func__,
                    __LINE__);
            }
        } else if (ext->conn_state == connection_state_connection_in_progress) {
            candidate = ext->candidates_list.scan_list;
            for (i = 0; i < ext->candidates_list.scan_count; i++) {
                if ((candidate->conn_attempt == connection_attempt_wait) && (candidate->conn_retry_attempt < STA_MAX_CONNECT_ATTEMPT)) {
                    found_candidate = true;
                    break;
                }
                candidate++;
            }
            if (found_candidate == false) {
                candidate = NULL;
            }
        } else if (ext->conn_state == connection_state_disconnection_in_progress) {
            ext_set_conn_state(ext, connection_state_connection_in_progress, __func__, __LINE__);
            candidate = ext->candidates_list.scan_list;
            found_candidate = true;
        } else if ((ext->conn_state == connection_state_connected)) {
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                __LINE__);
        }
    }

    if (!is_devtype_pod() && send_event == true) {
        sprintf(name, "Device.WiFi.STA.%d.Connection.Status", index + 1);

        wifi_util_dbg_print(WIFI_CTRL, "%s:%d bus name: %s connection status: %s\n", __func__,
            __LINE__, name, ext_conn_status_to_str(sta_data->stats.connect_status));

        memset(&sta_conn_info, 0, sizeof(wifi_sta_conn_info_t));

        sta_conn_info.connect_status =  sta_data->stats.connect_status;
        memcpy(sta_conn_info.bssid, sta_data->bss_info.bssid, sizeof(sta_conn_info.bssid));

        memset(&data, 0, sizeof(raw_data_t));
        data.data_type = bus_data_type_bytes;
        data.raw_data.bytes = (void *)&sta_conn_info;
        data.raw_data_len = sizeof(wifi_sta_conn_info_t);
        rc = 0;
        rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle, name, &data);
		if (ctrl->rf_status_down == false) {
            if (rc != bus_error_success) {
                wifi_util_dbg_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn(): Event failed\n", __func__, __LINE__);
                return RETURN_ERR;
            }
		} else {
			wifi_util_dbg_print(WIFI_CTRL, "%s:%d: bus_event_publish_fn() status rc:%d\n", __func__, __LINE__, rc);
		}
    }

    if (ext->new_bss_delayed)
    {
        ext->new_bss_delayed = false;

        if (ext->conn_state == connection_state_connected &&
            memcmp(sta_data->bss_info.bssid, ext->new_bss.external_ap.bssid, sizeof(sta_data->bss_info.bssid))) {
            ext_set_conn_state(ext, connection_state_disconnection_in_progress, __func__, __LINE__);
            schedule_connect_sm(svc);
        } else if (ext->conn_state != connection_state_connected) {
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
            schedule_connect_sm(svc);
        } else {
            memset(&ext->new_bss, 0, sizeof(bss_candidate_t));
        }
    } else if (candidate != NULL) {
        if ((ext->conn_state != connection_state_connected) && (found_candidate == true) && (candidate->conn_retry_attempt >= STA_MAX_CONNECT_ATTEMPT)) {
            // fallback to last connected bssid if new bssid fails
            if (ext->conn_state == connection_state_connection_to_nb_in_progress &&
                is_connected_to_bssid(ext)) {
                ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
            } else {
                candidate->conn_attempt = connection_attempt_failed;
                ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                    __LINE__);
            }

            schedule_connect_sm(svc);
        } else {
            //ext_try_connecting(svc);
            wifi_util_info_print(WIFI_CTRL, "%s:%d connection state: %s\r\n", __func__,
                __LINE__, ext_conn_state_to_str(ext->conn_state));
            schedule_connect_sm(svc);
        }
    } else if((found_candidate == false) && (ext->conn_state != connection_state_connected)
#ifdef UWM_EXT_WPS_SUPPORT
              // Skip the regular connection algorithm while a WPS session owns the station
              && (ext->conn_state != connection_state_set_wps_sta_mode_started)
              && (ext->conn_state != connection_state_set_wps_sta_mode)
              && (ext->conn_state != connection_state_set_wps_sta_mode_completed)
#endif
	      ) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d candidate null connection state: %s\r\n",
            __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));
        if (ext->conn_state != connection_state_disconnected_scan_list_none) {
            ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__,
                __LINE__);
        }
        schedule_connect_sm(svc);
    } else {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: candidate null connection state: %s\r\n", __func__,
            __LINE__, ext_conn_state_to_str(ext->conn_state));
    }
    
    return 0;
}

int process_ext_channel_change(vap_svc_t *svc, void *arg)
{
    if ((svc == NULL) || (arg == NULL)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: NULL pointers \n", __func__, __LINE__);
        return 0;
    }
    
    vap_svc_ext_t *ext;
    wifi_ctrl_t *ctrl;
    wifi_channel_change_event_t *ch_chg;

    ext = &svc->u.ext;
    ctrl = svc->ctrl;
    ch_chg = (wifi_channel_change_event_t *) arg;

    if (ext->conn_state == connection_state_connected_wait_for_csa) {
        if (ch_chg->channel == ext->go_to_channel) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d: csa channel: %u, width: %u, radio: %u\n",
                __func__, __LINE__, ch_chg->channel, ch_chg->channelWidth, ch_chg->radioIndex);
            ext->channel_change_pending_map &= ~(1 << ext->connected_vap_index);
            scheduler_cancel_timer_task(ctrl->sched, ext->ext_csa_wait_timeout_handler_id);
            ext->ext_csa_wait_timeout_handler_id = 0;
            ext_set_conn_state(ext, connection_state_connected, __func__, __LINE__);
            schedule_connect_sm(svc);
        }
    }

    return 0;
}

#ifdef UWM_EXT_WPS_SUPPORT
int vap_svc_mesh_ext_wps_reonboard_started(vap_svc_t *svc, unsigned int vap_index)
{
    vap_svc_ext_t *ext = &svc->u.ext;
    wifi_vap_info_t *vap = get_wifidb_vap_parameters(vap_index);

    if (vap == NULL || vap->vap_mode != wifi_vap_mode_sta || vap_svc_is_mesh_ext(vap_index) == false) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid mesh STA VAP index %u for WPS re-onboarding\n", __func__, __LINE__, vap_index);
        return -1;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d: Restarting WPS onboarding on VAP %u\n", __func__, __LINE__, vap_index);

    // HAL dropped the link, re-enter the startup WPS state and keep the VAP config for backhaul selection
    ext->wps_onboarding_vap_index = vap_index;
    ext->wps_reonboard_active = true;
    ext_set_conn_state(ext, connection_state_set_wps_sta_mode_started, __func__, __LINE__);
    schedule_connect_sm(svc);

    return 0;
}

int vap_svc_mesh_ext_wps_reonboard_aborted(vap_svc_t *svc, unsigned int vap_index)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    if (!ext->wps_reonboard_active || ext->wps_onboarding_vap_index != vap_index) {
        return 0;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d: WPS re-onboarding aborted on VAP %u; restoring previous backhaul\n", __func__, __LINE__, vap_index);

    ext->wps_reonboard_active = false;
    ext_set_conn_state(ext, connection_state_disconnected_scan_list_none, __func__, __LINE__);
    schedule_connect_sm(svc);
    return 0;
}

//Handle WPS credentials received event for station interface
int vap_svc_mesh_ext_wps_credentials_received(vap_svc_t *svc, unsigned int vap_index)
{
    vap_svc_ext_t *ext = &svc->u.ext;

    wifi_util_info_print(WIFI_CTRL, "%s:%d: WPS credentials received for vap_index %d\n", __func__, __LINE__, vap_index);

    /* Credentials are already updated in vap_info structure by wifi_hal_wps_event */
    /* Just set the connection state to set_wps_sta_mode_completed */
    if (ext->conn_state == connection_state_set_wps_sta_mode ||
        ext->conn_state == connection_state_set_wps_sta_mode_started ||
	    ext->conn_state == connection_state_disconnected_scan_list_none) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: Setting state to set_wps_sta_mode_completed current state: %s\n",
            __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));

        ext->wps_onboarding_vap_index = vap_index;
        ext->wps_reonboard_active = false;
        ext_set_conn_state(ext, connection_state_set_wps_sta_mode_completed, __func__, __LINE__);

        /* Schedule connect algorithm to process the state change */
        schedule_connect_sm(svc);
    } else {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: WPS credentials received but not in expected state current state: %s\n",
            __func__, __LINE__, ext_conn_state_to_str(ext->conn_state));
    }

    return 0;
}
#endif

int process_ext_hal_ind(vap_svc_t *svc, wifi_event_subtype_t sub_type, void *arg)
{
    switch (sub_type) {
    case wifi_event_scan_results:
        process_ext_scan_results(svc, arg);
        break;

    case wifi_event_hal_sta_conn_status:
        process_ext_sta_conn_status(svc, arg);
        break;

    case wifi_event_hal_channel_change:
        process_ext_channel_change(svc, arg);
        break;

    case wifi_event_hal_pre_assoc_fail:
    case wifi_event_hal_post_assoc_fail:
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d: Ignored HAL event: %s\r\n",__func__, __LINE__,
		      wifi_event_subtype_to_string(sub_type));
        break;

    default:
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: assert - sub_type:%s\r\n", __func__, __LINE__,
            wifi_event_subtype_to_string(sub_type));
        assert(sub_type >= wifi_event_hal_max);
        break;
    }

    return 0;
}

int process_ext_command(vap_svc_t *svc, wifi_event_subtype_t sub_type, void *arg)
{
    switch (sub_type) {
    case wifi_event_type_device_network_mode:
        break;

    case wifi_event_type_trigger_disconnection:
        process_ext_trigger_disconnection(svc, arg);
        break;

    case wifi_event_type_eth_bh_status:
        break;

    default:
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: assert - sub_type:%s\r\n", __func__, __LINE__,
            wifi_event_subtype_to_string(sub_type));
        assert(sub_type >= wifi_event_command_max);
        break;
    }

    return 0;
}

int process_ext_exec(vap_svc_t *svc, wifi_event_subtype_t sub_type, void *arg)
{
    switch (sub_type) {
    case wifi_event_exec_timeout:
        process_ext_exec_timeout(svc, arg);
        break;

    default:
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: assert - sub_type:%s\r\n", __func__, __LINE__,
            wifi_event_subtype_to_string(sub_type));
        assert(sub_type >= wifi_event_exec_max);
        break;
    }

    return 0;
}

int process_ext_webconfig(vap_svc_t *svc, wifi_event_subtype_t sub_type, void *arg)
{
    switch (sub_type) {
        case wifi_event_webconfig_set_data:
            process_ext_webconfig_set_data(svc, arg);
            break;

        case wifi_event_webconfig_set_data_sta_bssid:
            process_ext_webconfig_set_data_sta_bssid(svc, arg);
            break;

        default:
            break;
    }

    return 0;
}

int vap_svc_mesh_ext_event(vap_svc_t *svc, wifi_event_type_t type, wifi_event_subtype_t sub_type,
    vap_svc_event_t event, void *arg)
{
    switch (type) {
    case wifi_event_type_exec:
        process_ext_exec(svc, sub_type, arg);
        break;

    case wifi_event_type_command:
        process_ext_command(svc, sub_type, arg);
        break;

    case wifi_event_type_hal_ind:
        process_ext_hal_ind(svc, sub_type, arg);
        break;

    case wifi_event_type_webconfig:
        process_ext_webconfig(svc, sub_type, arg);
        break;

    default:
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: default - sub_type:%s\r\n", __func__, __LINE__,
            wifi_event_subtype_to_string(sub_type));
        break;
    }

    return 0;
}
