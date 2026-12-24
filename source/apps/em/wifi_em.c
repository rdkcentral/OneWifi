/************************************************************************************
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:

  Copyright 2025 RDK Management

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

#include "scheduler.h"
#include "wifi_em_utils.h"
#include "wifi_em.h"
#include "wifi_hal.h"
#include "wifi_hal_ap.h"
#include "wifi_mgr.h"
#include "wifi_monitor.h"
#include "common/ieee802_11_defs.h"
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <cjson/cJSON.h>
#include <netinet/ether.h>

// Needs BIT() from utils/common.h, which ieee802_11_defs.h pulls in above.
#include "common/ieee802_11_common.h"

#define DCA_TO_APP 1
#define APP_TO_DCA 2

#define EM_NEIGBOUR_SCAN_PROVIDER_DELAY_SEC 5 // 5 Seconds
#define EM_NEIGBOUR_SCAN_INTERVAL_MSEC 60000 // 60 Seconds
#define EM_DEF_LINK_METRICS_COLLECT_INTERVAL_MSEC 10000 // 10 Seconds
#define EM_BSS_COLOR_DEFAULT 0x3F
#define EM_SCAN_TYPE_ACTIVE 1
#define MAX_STA_COUNT_JSON MAX_ACL_COUNT // Maximum STAs per block request (driver ACL limit)
#define MAC_ADDR_STR_LEN \
    18 // MAC address string length (xx:xx:xx:xx:xx:xx = 17 chars + null terminator)

static bool is_monitor_done = false;
static pthread_mutex_t monitor_done_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_btm_pending_valid = false;
static em_btm_req_ctrl_msg_t g_pending_btm;

static bool wifi_em_refresh_tx_power(UINT tx_power[MAX_NUM_RADIOS], unsigned int *num_radios)
{
    unsigned int radio_count = getNumberRadios();

    if (tx_power == NULL || num_radios == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: invalid arguments\n", __func__, __LINE__);
        return false;
    }
    if (radio_count == 0 || radio_count > MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_EM, "%s:%d: invalid radio count %u\n", __func__, __LINE__,
            radio_count);
        return false;
    }

    wifi_util_info_print(WIFI_EM, "%s:%d: refreshing transmit power from HAL for %u radios\n",
        __func__, __LINE__, radio_count);

    for (unsigned int i = 0; i < radio_count; i++) {
        ULONG curr_txpower = 0;
        int rc = wifi_hal_getRadioTransmitPower((INT)i, &curr_txpower);
        if (rc != RETURN_OK) {
            wifi_util_error_print(WIFI_EM,
                "%s:%d: failed to read tx power for radio_index=%u (rc=%d)\n", __func__, __LINE__,
                i, rc);
            return false;
        }
        if (curr_txpower == 0 || curr_txpower > UINT_MAX) {
            wifi_util_error_print(WIFI_EM,
                "%s:%d: invalid tx power %lu for radio_index=%u\n", __func__, __LINE__,
                curr_txpower, i);
            return false;
        }

        tx_power[i] = (UINT)curr_txpower;
        wifi_util_info_print(WIFI_EM, "%s:%d: radio_index=%u curr_txpower=%lu\n", __func__,
            __LINE__, i, curr_txpower);
    }

    *num_radios = radio_count;
    return true;
}

// Structure to track pending block timers
typedef struct pending_block_node {
    kick_details_t *kick_details;
    struct pending_block_node *next;
} pending_block_node_t;

static pending_block_node_t *pending_blocks_head = NULL;
static pthread_mutex_t pending_blocks_lock = PTHREAD_MUTEX_INITIALIZER;

static vap_acl_state_t g_vap_acl_state[MAX_TRACKED_VAPS];
static pthread_mutex_t g_vap_acl_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    em_policy_req_type_t policy_type;
    em_config_t policy_config;
    mac_addr_t ruid[MAX_NUM_RADIOS];
    wifi_app_t *app;
    int sched_id;
    int current_interval;
} em_ap_report_callback_arg_t;

typedef struct {
    sta_data_t assoc_stats[BSS_MAX_NUM_STATIONS];
    bool threshold_hit[BSS_MAX_NUM_STATIONS];
    unsigned int hit_count;
    size_t stat_array_size;
} client_assoc_data_t;

typedef struct {
    sta_client_type_data_t sta_client_type;
} client_type_data_t;

typedef struct {
    client_assoc_data_t client_assoc_data[MAX_NUM_VAP_PER_RADIO];
    unsigned int assoc_stats_vap_presence_mask;
    unsigned int req_stats_vap_mask;
} em_client_assoc_stats_t;

typedef struct {
    wifi_associated_dev3_t associated_dev3;
    mac_address_t link_mac;
    struct timespec last_update_time; // last_update_time for wifi_associated_dev3_t
} wifi_associated_dev3_timestamp_t;

typedef struct {
    int vap_index;
    ap_metrics_t ap_metrics;
    int sta_count;
    hash_map_t *client_stats_map; // wifi_associated_dev3_timestamp_t
} ap_metrics_data_t;

typedef struct {
    int radio_index;
    radio_metrics_t radio_metrics;
    ap_metrics_data_t ap_data[MAX_NUM_VAP_PER_RADIO];
} em_ap_radio_report_t;

typedef struct {
    em_ap_report_callback_arg_t args;
    em_ap_radio_report_t radio_report[MAX_NUM_RADIOS];
} em_ap_metrics_report_cache_t;

typedef struct {
    mac_addr_t bh_sta_mac_addr;
    bssid_t target_bssid;
    unsigned char op_class;
    unsigned char channel_num;
} bh_steering_req_t;

// Content of the Backhaul Steering Request TLV, the agent sets it on the bus as is
_Static_assert(sizeof(bh_steering_req_t) == 14, "bh_steering_req_t must match the TLV");

// em_ap_metrics_report_cache_t em_ap_metrics_report_cache[MAX_NUM_RADIOS] = { 0 };
em_ap_metrics_report_cache_t em_ap_metrics_report_cache = { 0 };
em_client_assoc_stats_t em_client_assoc_stats[MAX_NUM_RADIOS] = { 0 };
client_type_data_t client_type_info = { 0 };

/* Internal helper that carries the fields for a failed-connection event.
 * NOT the RBUS payload; em_publish_failed_connection() serialises this struct
 * into a JSON string before publishing:
 *   {"bssid":"<xx:xx:xx:xx:xx:xx>","sta_mac":"<xx:xx:xx:xx:xx:xx>","status":<u16>,"reason":<u16>}
 * For pre-association failures (auth/assoc reject): status != 0, reason = 0.
 * For post-association failures (deauth/disassoc):  status = 0, reason != 0. */
typedef struct {
    uint8_t bssid[6];
    uint8_t sta_mac[6];
    uint16_t status;
    uint16_t reason;
} wifi_em_failed_conn_t;

/* Previous survey counters per radio, to turn cumulative HAL times into per-window deltas. */
typedef struct {
    int chan;
    unsigned long long total;
    unsigned long long busy;
    unsigned long long busy_tx;
    unsigned long long busy_self;
    unsigned long long busy_rx;
} em_chan_survey_prev_t;

static em_chan_survey_prev_t em_chan_survey_prev[MAX_NUM_RADIOS] = { 0 };

typedef struct {
    mac_address_t link_mac;
    wifi_associated_dev3_t dev3;
} em_mld_link_stats_t;

typedef struct {
    unsigned int num_links;
    em_mld_link_stats_t links[MAX_NUM_RADIOS];
} em_mld_disassoc_stats_t;

static int em_rssi_to_rcpi(int rssi)
{
    if (!rssi)
        return 255;
    if (rssi < -110)
        return 0;
    if (rssi > 0)
        return 220;
    return (rssi + 110) * 2;
}

static int em_get_radio_index_from_mac(mac_addr_t ruuid)
{
    unsigned int num_of_radios = getNumberRadios();
    wifi_vap_info_map_t *vap_map;
    mac_addr_str_t rad_str;
    mac_addr_str_t bss_str;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;

    to_mac_str(ruuid, rad_str);

    for (unsigned int i = 0; i < num_of_radios; i++) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(i);
        for (unsigned int j = 0; vap_map && j < vap_map->num_vaps; j++) {
            to_mac_str(vap_map->vap_array[j].u.bss_info.bssid, bss_str);
            // wifi_util_dbg_print(WIFI_EM, "%s:%d comparing ruuid[%s] with bss mac: %s\n",
            // __func__, __LINE__, rad_str, bss_str);
            if (memcmp(ruuid, vap_map->vap_array[j].u.bss_info.bssid, sizeof(mac_addr_t)) == 0) {
                // wifi_util_dbg_print(WIFI_EM, "%s:%d Radio Index: %d found for radio mac: %s\n",
                // __func__, __LINE__, vap_map->vap_array[j].radio_index, rad_str);
                return vap_map->vap_array[j].radio_index;
            }
        }

        /* Check against radio's own interface MAC */
        for (unsigned int k = 0;
             k < (sizeof(wifi_prop->radio_interface_map) / sizeof(radio_interface_mapping_t));
             k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == i) {
                mac_addr_t radio_mac = { 0 };
                if (mac_address_from_name(wifi_prop->radio_interface_map[k].interface_name,
                        radio_mac) != RETURN_OK) {
                    wifi_util_dbg_print(WIFI_EM, "%s:%d failed to get MAC for iface %s\n", __func__,
                        __LINE__, wifi_prop->radio_interface_map[k].interface_name);
                    break;
                }
                if (memcmp(ruuid, radio_mac, sizeof(mac_addr_t)) == 0)
                    return i;
                break;
            }
        }
    }

    wifi_util_error_print(WIFI_EM, "%s:%d Radio Index not found for radio mac: %s\n", __func__,
        __LINE__, rad_str);

    return RETURN_ERR;
}

static int em_get_vap_index_from_bssid(mac_addr_t bssid)
{
    unsigned int num_of_radios = getNumberRadios();
    wifi_vap_info_map_t *vap_map;
    mac_addr_str_t bss_str, search_str;

    to_mac_str(bssid, search_str);

    for (unsigned int i = 0; i < num_of_radios; i++) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(i);
        if (vap_map == NULL) {
            continue;
        }
        for (unsigned int j = 0; j < vap_map->num_vaps; j++) {
            if (isVapSTAMesh(vap_map->vap_array[j].vap_index)) {
                continue;
            }
            to_mac_str(vap_map->vap_array[j].u.bss_info.bssid, bss_str);
            if (memcmp(bssid, vap_map->vap_array[j].u.bss_info.bssid, sizeof(mac_addr_t)) == 0) {
                wifi_util_dbg_print(WIFI_EM, "%s:%d VAP Index: %d found for BSSID: %s\n", __func__,
                    __LINE__, vap_map->vap_array[j].vap_index, bss_str);
                return vap_map->vap_array[j].vap_index;
            }
        }
    }

    wifi_util_error_print(WIFI_EM, "%s:%d VAP Index not found for BSSID %s\n", __func__, __LINE__,
        search_str);

    return RETURN_ERR;
}

static int em_match_radio_index_to_policy_index(radio_metrics_policies_t *radio_metrics_policies,
    int radio_index)
{
    int radio_count = radio_metrics_policies->radio_count;
    int found_index;
    mac_addr_t radio_mac;
    radio_interface_mapping_t *radio_iface_map = NULL;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;
    unsigned int k = 0;

    // Testing the code for RCPI-based link metrics is required.
    // Will reassess this block during that process.
    /* for (int i = 0; i < radio_count; i++) {
        found_index = em_get_radio_index_from_mac(
            radio_metrics_policies->radio_metrics_policy[i].ruid);
        if (found_index == radio_index)
            return i;
    } */
    for (k = 0; k < (sizeof(wifi_prop->radio_interface_map) / sizeof(radio_interface_mapping_t));
         k++) {
        if (wifi_prop->radio_interface_map[k].radio_index == (unsigned int)radio_index) {
            radio_iface_map = &(wifi_prop->radio_interface_map[k]);
            break;
        }
    }

    if (radio_iface_map == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Unable to find the interface map entry\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }

    mac_address_from_name(radio_iface_map->interface_name, radio_mac);
    for (int i = 0; i < radio_count; i++) {
        found_index = em_get_radio_index_from_mac(radio_mac);
        if (found_index == radio_index)
            return i;
    }

    wifi_util_error_print(WIFI_EM, "%s:%d Radio Index was not matched with policy\n", __func__,
        __LINE__);

    return RETURN_ERR;
}

int em_common_config_to_monitor_queue(wifi_monitor_data_t *data, em_config_t *em_config)
{
    int index = RETURN_ERR;
    int radio_count = em_config->radio_metrics_policies.radio_count;

    for (int i = 0; i < radio_count; i++) {
        data[i].u.mon_stats_config.inst = wifi_app_inst_easymesh;

        index = em_get_radio_index_from_mac(
            em_config->radio_metrics_policies.radio_metrics_policy[i].ruid);

        if (index == RETURN_ERR) {
            return RETURN_ERR;
        }
    }
    return RETURN_OK;
}

int em_route(wifi_event_route_t *route)
{
    memset(route, 0, sizeof(wifi_event_route_t));
    route->dst = wifi_sub_component_mon;
    route->u.inst_bit_map = wifi_app_inst_easymesh;
    return RETURN_OK;
}

/* Accumulates a Client MLD link's packet, error, and unicast-byte counters in AP metrics. */
static void em_accumulate_mld_traffic_stats(ap_metrics_t *total, const wifi_associated_dev3_t *dev3)
{
    total->mld_packets_sent += dev3->cli_PacketsSent;
    total->mld_packets_received += dev3->cli_PacketsReceived;
    total->mld_packet_errors += dev3->cli_ErrorsSent;
    total->mld_unicast_bytes_sent += dev3->cli_BytesSent;
    total->mld_unicast_bytes_received += dev3->cli_BytesReceived;
    /* HAL provides aggregate per-client bytes only; use them as unicast and leave
     * multicast/broadcast counters at zero till HAL provides them. */
}

/* Get this VAP's Client MLD link MAC from the control-layer map. The map is updated before monitor
 * samples reach this app, so a sample for a departed client finds no entry. */
static bool em_get_mld_link_mac_for_vap(unsigned int vap_index, const unsigned char *sta_mac,
    mac_address_t link_mac)
{
    rdk_wifi_vap_info_t *rdk_vap = get_wifidb_rdk_vap_info(vap_index);
    assoc_dev_data_t *assoc;
    mac_addr_str_t sta_str;
    bool found = false;
    unsigned int i;

    if (rdk_vap == NULL || rdk_vap->associated_devices_lock == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Missing association map lock for VAP %u\n",
            __func__, __LINE__, vap_index);
        return false;
    }
    to_mac_str((unsigned char *)sta_mac, sta_str);
    pthread_mutex_lock(rdk_vap->associated_devices_lock);
    assoc = rdk_vap->associated_devices_map == NULL ? NULL : hash_map_get(rdk_vap->associated_devices_map, sta_str);
    if (assoc != NULL) {
        for (i = 0; i < MAX_NUM_RADIOS; i++) {
            if (assoc->mld_info.cli_LinkInfo[i].cli_Valid &&
                assoc->mld_info.cli_LinkInfo[i].cli_VapIndex == vap_index) {
                memcpy(link_mac, assoc->mld_info.cli_LinkInfo[i].cli_LinkAddress,
                    sizeof(mac_address_t));
                found = !is_zero_mac(link_mac);
                break;
            }
        }
    }
    pthread_mutex_unlock(rdk_vap->associated_devices_lock);
    if (!found) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d: Ignoring unassociated MLD sample for %s on VAP %u\n",
            __func__, __LINE__, sta_str, vap_index);
    }
    return found;
}

/* Retire a link's old BSS cache entry before storing its new association. */
static bool em_retire_mld_link_stats(unsigned int vap_index, const wifi_associated_dev3_t *dev3,
    const unsigned char *link_mac)
{
    unsigned int radio_index;
    unsigned int vap_slot;
    ap_metrics_data_t *ap_data;
    wifi_associated_dev3_timestamp_t *stats;
    wifi_vap_info_t *vap;
    mac_addr_str_t bssid_str, sta_str;
    char key[64];

    to_mac_str((unsigned char *)dev3->cli_MACAddress, sta_str);
    for (radio_index = 0; radio_index < MAX_NUM_RADIOS; radio_index++) {
        for (vap_slot = 0; vap_slot < MAX_NUM_VAP_PER_RADIO; vap_slot++) {
            ap_data = &em_ap_metrics_report_cache.radio_report[radio_index].ap_data[vap_slot];
            if (ap_data->client_stats_map == NULL || ap_data->vap_index == (int)vap_index) {
                continue;
            }
            vap = getVapInfo(ap_data->vap_index);
            if (vap == NULL) {
                wifi_util_error_print(WIFI_EM, "%s:%d: Missing VAP on radio %u slot %u\n", __func__, __LINE__,
                    radio_index, vap_slot);
                return false;
            }
            to_mac_str(vap->u.bss_info.bssid, bssid_str);
            snprintf(key, sizeof(key), "%s@%s", bssid_str, sta_str);
            stats = hash_map_get(ap_data->client_stats_map, key);
            if (stats == NULL ||
                memcmp(stats->associated_dev3.cli_MLDAddr, dev3->cli_MLDAddr, sizeof(mac_address_t)) != 0 ||
                memcmp(stats->link_mac, link_mac, sizeof(mac_address_t)) != 0) {
                continue;
            }
            em_accumulate_mld_traffic_stats(&ap_data->ap_metrics, &stats->associated_dev3);
            free(hash_map_remove(ap_data->client_stats_map, key));
        }
    }

    return true;
}

/* Adds a link's stats once; returns false if its MAC is invalid or the report is full. */
static bool em_add_mld_link_stats(em_mld_disassoc_stats_t *mld,
    const wifi_associated_dev3_t *dev3, const unsigned char *link_mac)
{
    unsigned int i;

    for (i = 0; i < mld->num_links; i++) {
        if (memcmp(mld->links[i].link_mac, link_mac, sizeof(mac_address_t)) == 0) {
            mac_addr_str_t link_str;

            to_mac_str((unsigned char *)link_mac, link_str);
            wifi_util_error_print(WIFI_EM, "%s:%d: Ignoring duplicate MLD link %s\n",
                __func__, __LINE__, link_str);
            return true;
        }
    }
    if (is_zero_mac(link_mac) || mld->num_links >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Missing link address or too many MLD links\n",
            __func__, __LINE__);
        return false;
    }
    memcpy(mld->links[mld->num_links].link_mac, link_mac, sizeof(mac_address_t));
    mld->links[mld->num_links].dev3 = *dev3;
    mld->num_links++;

    return true;
}

/* Collects and removes cached links for a departing Client MLD, adding their counters to AP metrics.
 * The HAL reports one departure for the whole MLD, so include the triggering and cached links. */
static bool em_collect_mld_disassoc_stats(const wifi_associated_dev3_t *dev3,
    const unsigned char *link_mac, em_mld_disassoc_stats_t *mld)
{
    unsigned int radio_index;
    unsigned int vap_slot;
    wifi_associated_dev3_timestamp_t *stats;
    hash_map_t *map;
    wifi_vap_info_t *vap;
    mac_addr_str_t bssid_str, sta_str;
    char key[64];

    mld->num_links = 0;
    /* A zero link_mac means the triggering link had no cached sample; collect only its siblings. */
    if (!is_zero_mac(link_mac) && !em_add_mld_link_stats(mld, dev3, link_mac)) {
        return false;
    }
    to_mac_str((unsigned char *)dev3->cli_MACAddress, sta_str);
    for (radio_index = 0; radio_index < MAX_NUM_RADIOS; radio_index++) {
        for (vap_slot = 0; vap_slot < MAX_NUM_VAP_PER_RADIO; vap_slot++) {
            map = em_ap_metrics_report_cache.radio_report[radio_index].ap_data[vap_slot]
                      .client_stats_map;
            if (map == NULL) {
                continue;
            }
            vap = getVapInfo(
                em_ap_metrics_report_cache.radio_report[radio_index].ap_data[vap_slot].vap_index);
            if (vap == NULL) {
                wifi_util_error_print(WIFI_EM, "%s:%d: Missing VAP on radio %u slot %u\n",
                    __func__, __LINE__, radio_index, vap_slot);
                return false;
            }
            to_mac_str(vap->u.bss_info.bssid, bssid_str);
            snprintf(key, sizeof(key), "%s@%s", bssid_str, sta_str);
            stats = hash_map_get(map, key);
            if (stats == NULL || memcmp(stats->associated_dev3.cli_MLDAddr, dev3->cli_MLDAddr,
                    sizeof(mac_address_t)) != 0) {
                continue;
            }
            if (!em_add_mld_link_stats(mld, &stats->associated_dev3, stats->link_mac)) {
                return false;
            }
            /* Each removed cache entry contributes once to its own BSS totals. */
            em_accumulate_mld_traffic_stats(&em_ap_metrics_report_cache.radio_report[radio_index]
                               .ap_data[vap_slot].ap_metrics,
                &stats->associated_dev3);
            free(hash_map_remove(map, key));
        }
    }

    return true;
}

int em_client_stats_store(unsigned int radio_index, unsigned int vap_index, int sta_cnt,
    wifi_associated_dev3_t *dev3, struct timespec *timestamp, const unsigned char *link_mac)
{
    wifi_associated_dev3_timestamp_t *stats = NULL;
    wifi_associated_dev3_timestamp_t *new_stats = NULL;
    mac_addr_str_t mac_str = { 0 }, bss_str = { 0 };
    char key[64] = { 0 };
    int arr_vap_index = -1;
    unsigned int i = 0;
    wifi_vap_info_t *vap_info = NULL;
    mac_address_t assoc_link_mac = { 0 };
    bool is_mld_client;

    if (dev3 == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d null stats=%d\n", __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }

    if (radio_index >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_EM, "%s:%d invalid radio_index=%d\n", __func__, __LINE__,
            radio_index);
        return RETURN_ERR;
    }

    for (i = 0; i < MAX_NUM_VAP_PER_RADIO; i++) {
        wifi_util_dbg_print(WIFI_EM,
            "%s:%d vap_index=%d, radio_index=%d and cache[%d]'s Vap index = %d\n", __func__,
            __LINE__, vap_index, radio_index, i,
            em_ap_metrics_report_cache.radio_report[radio_index].ap_data[i].vap_index);
        if (vap_index ==
            (unsigned int)em_ap_metrics_report_cache.radio_report[radio_index]
                .ap_data[i]
                .vap_index) {
            arr_vap_index = i;
            break;
        } else {
            arr_vap_index = -1;
        }
    }

    if (arr_vap_index == -1) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d Vap map not found for vapIndex: %d\n", __func__,
            __LINE__, vap_index);
        return RETURN_ERR;
    }

    em_ap_metrics_report_cache.radio_report[radio_index].ap_data[arr_vap_index].sta_count = sta_cnt;

    vap_info = getVapInfo(vap_index);
    if (vap_info == NULL) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d Vap not found for vap index:%d\n", __func__, __LINE__,
            vap_index);
        return RETURN_ERR;
    }
    is_mld_client = dev3->cli_MLDEnable;
    /* Drop a sample whose link is not the current association's link on this VAP */
    if (is_mld_client &&
        (!em_get_mld_link_mac_for_vap(vap_index, dev3->cli_MACAddress, assoc_link_mac) ||
            memcmp(assoc_link_mac, link_mac, sizeof(mac_address_t)) != 0)) {
        return RETURN_OK;
    }
    if (is_mld_client && !em_retire_mld_link_stats(vap_index, dev3, link_mac)) {
        return RETURN_ERR;
    }
    to_mac_str(vap_info->u.bss_info.bssid, bss_str);
    to_mac_str(dev3->cli_MACAddress, mac_str);
    snprintf(key, 64, "%s@%s", bss_str, mac_str);
    wifi_util_dbg_print(WIFI_EM, "%s:%d key while updating cache is =%s and arr_vap_index:%d\n",
        __func__, __LINE__, key, arr_vap_index);

    stats = (wifi_associated_dev3_timestamp_t *)hash_map_get(
        em_ap_metrics_report_cache.radio_report[radio_index]
            .ap_data[arr_vap_index]
            .client_stats_map,
        key);
    if (stats == NULL) {
        // add new entries
        new_stats = (wifi_associated_dev3_timestamp_t *)calloc(1,
            sizeof(wifi_associated_dev3_timestamp_t));
        if (new_stats == NULL) {
            wifi_util_error_print(WIFI_EM, "%s:%d null stats=%d\n", __func__, __LINE__,
                radio_index);
            return RETURN_ERR;
        }
        memcpy(&new_stats->associated_dev3, dev3, sizeof(wifi_associated_dev3_t));
        if (timestamp != NULL) {
            new_stats->last_update_time = *timestamp;
        }
        if (is_mld_client) {
            memcpy(new_stats->link_mac, link_mac, sizeof(mac_address_t));
        }
        hash_map_put(em_ap_metrics_report_cache.radio_report[radio_index]
                         .ap_data[arr_vap_index]
                         .client_stats_map,
            strdup(key), new_stats);
    } else {
        memcpy(&stats->associated_dev3, dev3, sizeof(wifi_associated_dev3_t));
        if (timestamp != NULL) {
            stats->last_update_time = *timestamp;
        }
        /* Keep the link MAC the sample was collected for */
        if (is_mld_client) {
            memcpy(stats->link_mac, link_mac, sizeof(mac_address_t));
        }
    }

    wifi_util_dbg_print(WIFI_EM, "%s:%d added sample for radio_index=%d, vap_index=%d, client=%s\n",
        __func__, __LINE__, radio_index, vap_index, mac_str);

    return RETURN_OK;
}

static int prepare_sta_traffic_stats_data(assoc_sta_traffic_stats_t *data,
    wifi_associated_dev3_timestamp_t *stats)
{
    if ((data == NULL) || (stats == NULL)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid args for encode stats\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    memcpy(data->sta_mac, stats->associated_dev3.cli_MACAddress, sizeof(mac_address_t));
    data->bytes_sent = stats->associated_dev3.cli_BytesSent;
    data->bytes_rcvd = stats->associated_dev3.cli_BytesReceived;
    data->packets_sent = stats->associated_dev3.cli_PacketsSent;
    data->packets_rcvd = stats->associated_dev3.cli_PacketsReceived;
    data->tx_packtes_errs = stats->associated_dev3.cli_ErrorsSent;
    data->rx_packtes_errs = stats->associated_dev3.cli_RxErrors;
    data->retrans_cnt = stats->associated_dev3.cli_RetransCount;
    return RETURN_OK;
}

static int prepare_sta_lins_metrics_data(per_sta_metrics_t *data,
    wifi_associated_dev3_timestamp_t *stats, unsigned int vap_index)
{
    sta_client_info_t *cli_data = NULL;
    mac_addr_str_t key = { 0 };
    wifi_vap_info_t *vap_info = NULL;
    struct timespec now;
    struct timespec diff;
    uint32_t delta_ms = 0;

    if ((data == NULL) || (stats == NULL)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid args for encode stats\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    vap_info = getVapInfo(vap_index);
    if (vap_info == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d Vap not found\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (stats->last_update_time.tv_sec != 0) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (((long)now.tv_nsec - (long)stats->last_update_time.tv_nsec) < 0) {
            diff.tv_sec = now.tv_sec - stats->last_update_time.tv_sec - 1;
            diff.tv_nsec = now.tv_nsec - stats->last_update_time.tv_nsec + 1000000000L;
        } else {
            diff.tv_sec = now.tv_sec - stats->last_update_time.tv_sec;
            diff.tv_nsec = now.tv_nsec - stats->last_update_time.tv_nsec;
        }
        delta_ms = ((uint64_t)diff.tv_sec * 1000) + (diff.tv_nsec / 1000000);
    } else {
        delta_ms = 0;
    }

    // Associated STA Link Metrics
    memcpy(data->sta_mac, stats->associated_dev3.cli_MACAddress, sizeof(mac_address_t));
    // Retrive client type info
    to_mac_str(stats->associated_dev3.cli_MACAddress, key);
    cli_data = hash_map_get(client_type_info.sta_client_type.client_type_map, key);
    if (cli_data != NULL) {
        memcpy(data->client_type, cli_data->client_type, sizeof(cli_data->client_type));
    }

    data->assoc_sta_link_metrics.num_bssid = 1; // must be changed for STA multiple associations
    memcpy(data->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].bssid,
        vap_info->u.bss_info.bssid, sizeof(mac_address_t));
    data->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].time_delta = delta_ms;
    data->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].est_mac_rate_down =
        (stats->associated_dev3.cli_LastDataDownlinkRate);
    data->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].est_mac_rate_up =
        (stats->associated_dev3.cli_LastDataUplinkRate);
    data->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].rcpi = em_rssi_to_rcpi(
        stats->associated_dev3.cli_RSSI);

    // Associated STA Extended Link Metrics
    data->assoc_sta_ext_link_metrics.num_bssid = 1; // must be changed for STA multiple associations
    memcpy(data->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].bssid,
        vap_info->u.bss_info.bssid, sizeof(mac_address_t));
    data->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].last_data_downlink_rate =
        stats->associated_dev3.cli_LastDataDownlinkRate;
    data->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].last_data_uplink_rate =
        stats->associated_dev3.cli_LastDataUplinkRate;
    data->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].utilization_receive =
        0; // do we have that data?
    data->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].utilization_transmit = 0;

    return RETURN_OK;
}

static int em_sta_stats_publish(wifi_app_t *app, client_assoc_data_t *stats, int stat_array_size,
    unsigned int vap_index)
{
    webconfig_subdoc_data_t *data;
    raw_data_t rdata;
    int rc;

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_EM,
            "%s: malloc failed to allocate webconfig_subdoc_data_t, size %d\n", __func__,
            sizeof(webconfig_subdoc_data_t));
        return -1;
    }

    // need to specify how to pack all the metrics, send one by one or into array?
    memset(data, 0, sizeof(webconfig_subdoc_data_t));
    memset(&rdata, 0, sizeof(raw_data_t));
    data->u.decoded.em_sta_link_metrics_rsp.vap_index = vap_index;
    data->u.decoded.em_sta_link_metrics_rsp.sta_count = stat_array_size;
    data->u.decoded.em_sta_link_metrics_rsp.vap_index = vap_index;
    data->u.decoded.em_sta_link_metrics_rsp.per_sta_metrics = (per_sta_metrics_t *)malloc(
        stat_array_size * sizeof(per_sta_metrics_t));

    for (int i = 0; i < MAX_NUM_VAP_PER_RADIO; i++) {
        stats[i].hit_count = 0;
        for (unsigned int j = 0; j < stats[i].stat_array_size; j++) {
            if (stats[i].threshold_hit[j] == true) {
                wifi_associated_dev3_timestamp_t sta_stats;

                stats[i].threshold_hit[j] = false;
                memset(&sta_stats, 0, sizeof(sta_stats));
                sta_stats.associated_dev3 = stats[i].assoc_stats[j].dev_stats;
                sta_stats.last_update_time = stats[i].assoc_stats[j].timestamp;
                prepare_sta_lins_metrics_data(
                    data->u.decoded.em_sta_link_metrics_rsp.per_sta_metrics, &sta_stats, vap_index);
            }
        }
    }

    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_em_ap_metrics_report) !=
        webconfig_error_none) {
        wifi_util_error_print(WIFI_EM, "%s:%d Error in encoding assocdev stats\n", __func__,
            __LINE__);
        free(data->u.decoded.em_sta_link_metrics_rsp.per_sta_metrics);
        free(data);
        return RETURN_ERR;
    }

    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)data->u.encoded.raw;
    rdata.raw_data_len = strlen(data->u.encoded.raw) + 1;

    rc = get_bus_descriptor()->bus_event_publish_fn(&app->ctrl->handle,
        WIFI_EM_STA_LINK_METRICS_REPORT, &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_EM, "%s:%d: bus: bus_event_publish_fn Event failed %d\n",
            __func__, __LINE__, rc);
        free(data->u.encoded.raw);
        free(data->u.decoded.em_sta_link_metrics_rsp.per_sta_metrics);
        free(data);
        return RETURN_ERR;
    }

    for (int i = 0; i < MAX_NUM_VAP_PER_RADIO; i++) {
        for (unsigned int j = 0; j < stats[i].stat_array_size; j++) {
            stats[i].threshold_hit[j] = false;
        }
    }

    free(data->u.encoded.raw);
    free(data->u.decoded.em_sta_link_metrics_rsp.per_sta_metrics);
    free(data);

    return RETURN_OK;
}

static int handle_ready_client_stats(wifi_app_t *app, client_assoc_data_t *stats, size_t stats_num,
    unsigned int vap_mask, unsigned int radio_index, unsigned int vap_index, int app_etype,
    int sta_sze)
{
    unsigned int tmp_vap_index = 0;
    unsigned int hit_count = 0;
    int tmp_vap_array_index = 0;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    int RCPI;
    int policy_index = em_match_radio_index_to_policy_index(
        &app->data.u.em_data.em_config.radio_metrics_policies, radio_index);

    if (policy_index == RETURN_ERR) {
        return RETURN_ERR;
    }

    int RCPI_threshold = app->data.u.em_data.em_config.radio_metrics_policies
                             .radio_metrics_policy[policy_index]
                             .sta_rcpi_threshold;
    int RCPI_hysteresis = app->data.u.em_data.em_config.radio_metrics_policies
                              .radio_metrics_policy[policy_index]
                              .sta_rcpi_hysteresis;

    if (!stats) {
        wifi_util_error_print(WIFI_EM, "%s:%d: stats is NULL for radio_index: %d\r\n", __func__,
            __LINE__, radio_index);
        return RETURN_ERR;
    }

    while (vap_mask) {
        /* check all VAPs */
        if (vap_mask & 0x1) {
            tmp_vap_array_index = convert_vap_index_to_vap_array_index(&wifi_mgr->hal_cap.wifi_prop,
                tmp_vap_index);
            if (tmp_vap_array_index >= 0 && tmp_vap_array_index < (int)stats_num) {
                size_t stat_array_size = stats[tmp_vap_array_index].stat_array_size;
                stats[tmp_vap_array_index].hit_count = 0;
                for (size_t i = 0; i < stat_array_size; i++) {
                    sta_data_t *sta_data = &stats[tmp_vap_array_index].assoc_stats[i];
                    if (!sta_data) {
                        continue;
                    }
                    if (sta_data->dev_stats.cli_Active == false) {
                        continue;
                    }

                    switch (app_etype) {
                    case em_app_event_type_assoc_stats_rcpi_monitor:
                        RCPI = em_rssi_to_rcpi(sta_data->dev_stats.cli_RSSI);
                        wifi_util_dbg_print(WIFI_EM, "%s:%d: RCPI:%d \r\n", __func__, __LINE__,
                            RCPI);
                        wifi_util_dbg_print(WIFI_EM, "%s:%d: RCPI_threshold: %d \r\n", __func__,
                            __LINE__, RCPI_threshold);
                        if (RCPI < RCPI_threshold) {
                            stats[tmp_vap_array_index].threshold_hit[i] = true;
                            stats[tmp_vap_array_index].hit_count++;
                            hit_count++;
                        } else if (stats[tmp_vap_array_index].threshold_hit[i] == true &&
                            RCPI < (RCPI_threshold + RCPI_hysteresis)) {
                            stats[tmp_vap_array_index].threshold_hit[i] = true;
                            stats[tmp_vap_array_index].hit_count++;
                            hit_count++;
                        } else {
                            stats[tmp_vap_array_index].threshold_hit[i] = false;
                        }
                        break;

                    case em_app_event_type_assoc_dev_stats_periodic:
                        em_client_stats_store(radio_index, tmp_vap_index, stat_array_size,
                            &sta_data->dev_stats, &sta_data->timestamp, sta_data->link_mac);
                        break;

                    default:
                        break;
                    }
                }
            }
        }
        tmp_vap_index++;
        vap_mask >>= 1;
    }

    if (hit_count > 0) {
        em_sta_stats_publish(app, stats, sta_sze, vap_index);
    }

    return RETURN_OK;
}
#if 0
/* Function is not called anywhere and causing compilation error
 * Previous call was removed here RDKB-59539 */
static int em_stop_metrics_report(int radio_index, wifi_app_t *app)
{
    wifi_monitor_data_t *data;
    wifi_event_route_t route;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    int interval = app->data.u.em_data.em_config.ap_metric_policy.interval;

    data = (wifi_monitor_data_t *)malloc(sizeof(wifi_monitor_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: data allocation failed\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    memset(data, 0, sizeof(wifi_monitor_data_t));

    if (app->data.u.em_data.em_config.ap_metric_policy.interval == 0) {
        interval = EM_DEF_LINK_METRICS_COLLECT_INTERVAL_MSEC;
    } else {
        interval = app->data.u.em_data.em_config.ap_metric_policy.interval;
    }

    data->u.mon_stats_config.args.radio_index = radio_index;
    data->u.mon_stats_config.interval_ms = interval;
    data->u.mon_stats_config.data_type = mon_stats_type_associated_device_stats;
    data->u.mon_stats_config.args.app_info = em_app_event_type_assoc_stats_rcpi_monitor;
    data->u.mon_stats_config.inst = wifi_app_inst_easymesh;
    data->u.mon_stats_config.req_state = mon_stats_request_state_stop;
    data->u.mon_stats_config.start_immediately = true;
    data->u.mon_stats_config.delay_provider_sec = EM_NEIGBOUR_SCAN_PROVIDER_DELAY_SEC;

    em_route(&route);

    push_event_to_monitor_queue(data, wifi_event_monitor_data_collection_config, &route);

    if (NULL != data) {
        free(data);
        data = NULL;
    }
}
#endif

int em_assoc_client_response(wifi_app_t *app, wifi_provider_response_t *provider_response)
{
    unsigned int radio_index = 0;
    unsigned int vap_index = 0;
    int vap_array_index = 0;
    radio_index = provider_response->args.radio_index;
    vap_index = provider_response->args.vap_index;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    char vap_name[32];

    wifi_util_info_print(WIFI_EM,
        "%s:%d: provider_response is for radio index: %d and vap index: %d\n", __func__, __LINE__,
        radio_index, vap_index);

    if (provider_response->stat_array_size <= 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d: provider_response is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (radio_index >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_EM, "%s:%d: invalid radio_index: %d\n", __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }

    if (convert_vap_index_to_name(&wifi_mgr->hal_cap.wifi_prop, vap_index, vap_name) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d: convert_vap_index_to_name failed for vap_index : %d\r\n", __func__, __LINE__,
            vap_index);
        return RETURN_ERR;
    }

    vap_array_index = convert_vap_name_to_array_index(&wifi_mgr->hal_cap.wifi_prop, vap_name);
    if (vap_array_index == -1) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d: convert_vap_name_to_array_index failed for vap_name: %s\r\n", __func__,
            __LINE__, vap_name);
        return RETURN_ERR;
    }

    unsigned int num_stats = provider_response->stat_array_size;
    if (num_stats > BSS_MAX_NUM_STATIONS) {
        wifi_util_error_print(WIFI_EM, "%s:%d: stat_array_size %u exceeds %d, clamping\n",
            __func__, __LINE__, num_stats, BSS_MAX_NUM_STATIONS);
        num_stats = BSS_MAX_NUM_STATIONS;
    }

    memset(em_client_assoc_stats[radio_index].client_assoc_data[vap_array_index].assoc_stats, 0,
        sizeof(em_client_assoc_stats[radio_index].client_assoc_data[vap_array_index].assoc_stats));
    memcpy(em_client_assoc_stats[radio_index].client_assoc_data[vap_array_index].assoc_stats,
        provider_response->stat_pointer, (sizeof(sta_data_t) * num_stats));
    em_client_assoc_stats[radio_index].client_assoc_data[vap_array_index].stat_array_size =
        num_stats;
    em_client_assoc_stats[radio_index].assoc_stats_vap_presence_mask |= (1 << vap_index);

    wifi_util_dbg_print(WIFI_EM, "%s:%d: vap_index : %d client array size : %d \r\n", __func__,
        __LINE__, vap_index, num_stats);

    if (em_client_assoc_stats[radio_index].assoc_stats_vap_presence_mask ==
        (em_client_assoc_stats[radio_index].req_stats_vap_mask &
            em_client_assoc_stats[radio_index].assoc_stats_vap_presence_mask)) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d: push stats for radio_index : %d \r\n", __func__,
            __LINE__, radio_index);
        handle_ready_client_stats(app, em_client_assoc_stats[radio_index].client_assoc_data,
            MAX_NUM_VAP_PER_RADIO, em_client_assoc_stats[radio_index].assoc_stats_vap_presence_mask,
            radio_index, vap_index, provider_response->args.app_info,
            num_stats);
        em_client_assoc_stats[radio_index].assoc_stats_vap_presence_mask = 0;
    }

    return RETURN_OK;
}

static void config_em_neighbour_scan(wifi_monitor_data_t *data, unsigned int radioIndex)
{
    wifi_event_route_t route;
    em_route(&route);

    data->u.mon_stats_config.data_type = mon_stats_type_neighbor_stats;
    data->u.mon_stats_config.args.app_info = em_app_event_type_neighbor_stats;

    wifi_util_dbg_print(WIFI_EM, "%s:%d Pushing the event for app %d \n", __func__, __LINE__,
        route.u.inst_bit_map);
    push_event_to_monitor_queue(data, wifi_event_monitor_data_collection_config, &route);
}

#if 0
/* Causing compilation issue since function call was commented out by RDKB-
59209 */
static void config_em_chan_util(wifi_monitor_data_t *data, unsigned int radioIndex)
{
    wifi_event_route_t route;
    em_route(&route);

    data->u.mon_stats_config.data_type = mon_stats_type_radio_channel_stats;
    data->u.mon_stats_config.args.app_info = em_app_event_type_chan_stats;

    wifi_util_dbg_print(WIFI_EM, "%s:%d Pushing the event for app %d \n", __func__, __LINE__,
        route.u.inst_bit_map);

    push_event_to_monitor_queue(data, wifi_event_monitor_data_collection_config, &route);
}
#endif

static int em_freq_to_op_class(unsigned int freq)
{
    u8 op_class = 0, channel = 0;

    if (ieee80211_freq_to_channel_ext(freq, 0, 0, &op_class, &channel) == NUM_HOSTAPD_MODES) {
        wifi_util_error_print(WIFI_EM, "%s:%d Failed to get op class for freq : %u\n", __func__,
            __LINE__, freq);
        return 0;
    }

    return op_class;
}

static int em_prepare_scan_response_data(wifi_provider_response_t *provider_response,
    channel_scan_response_t *scan_response)
{

    unsigned int scan_count = 0, radio_index;
    mac_address_t radio_mac;
    mac_addr_str_t mac_str;
    wifi_neighbor_ap2_t *wifi_scan_data = NULL;
    radio_interface_mapping_t *radio_iface_map = NULL;
    char time_str[32] = { 0 };
    int dwell_time = provider_response->args.dwell_time;

    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;

    wifi_scan_data = (wifi_neighbor_ap2_t *)provider_response->stat_pointer;
    if (wifi_scan_data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: wifi_scan_data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (provider_response->stat_array_size <= 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d: provider_response is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    radio_index = provider_response->args.radio_index;
    scan_count = provider_response->stat_array_size;
    wifi_util_dbg_print(WIFI_EM, "%s:%d radio_index : %d scan_count : %d\n", __func__, __LINE__,
        radio_index, scan_count);

    for (unsigned int k = 0;
         k < (sizeof(wifi_prop->radio_interface_map) / sizeof(radio_interface_mapping_t)); k++) {
        if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
            radio_iface_map = &(wifi_prop->radio_interface_map[k]);
            break;
        }
    }
    if (radio_iface_map == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Unable to find the interface map entry\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }

    memset(scan_response, 0, sizeof(channel_scan_response_t));

    mac_address_from_name(radio_iface_map->interface_name, radio_mac);
    memcpy(scan_response->ruid, radio_mac, sizeof(mac_address_t));

    get_formatted_time(time_str);

    for (unsigned int i = 0; i < scan_count; i++) {
        wifi_neighbor_ap2_t *src = &wifi_scan_data[i];

        int op_class = em_freq_to_op_class(src->ap_freq);
        if (op_class <= 0) {
            wifi_util_error_print(WIFI_EM, "%s:%d : Invalid op_class (%d). Skipping scan result.\n",
                __func__, __LINE__, op_class);
            continue;
        }

        if (strcmp(src->ap_SSID, "") == 0) {
            wifi_util_error_print(WIFI_EM, "%s:%d : Empty SSID found. Skipping scan result.\n",
                __func__, __LINE__);
            continue;
        }

        int res_index = -1;
        for (unsigned int j = 0; j < scan_response->num_results; j++) {
            if (scan_response->results[j].operating_class == op_class &&
                scan_response->results[j].channel == src->ap_Channel) {
                res_index = j;
                break;
            }
        }

        if (res_index == -1) {
            if (scan_response->num_results >= EM_MAX_RESULTS) {
                wifi_util_error_print(WIFI_EM,
                    "%s:%d : Maximum number of scan results reached. Skipping additional "
                    "results.\n",
                    __func__, __LINE__);
                continue;
            }
            res_index = scan_response->num_results;
            scan_response->results[res_index].operating_class = op_class;
            scan_response->results[res_index].channel = src->ap_Channel;
            scan_response->results[res_index].scan_status = 0;
            strncpy(scan_response->results[res_index].time_stamp, time_str,
                sizeof(scan_response->results[res_index].time_stamp));
            scan_response->results[res_index].utilization = src->ap_ChannelUtilization;
            scan_response->results[res_index].noise = src->ap_Noise;
            scan_response->results[res_index].num_neighbors = 0;
            scan_response->results[res_index].aggregate_scan_duration = 0;
            scan_response->results[res_index].scan_type = 0;
            scan_response->num_results++;
        }
        wifi_util_dbg_print(WIFI_EM, "%s:%d op_class : %d channel : %d\n", __func__, __LINE__,
            op_class, src->ap_Channel);

        channel_scan_result_t *res = &scan_response->results[res_index];
        if (res->num_neighbors < EM_MAX_NEIGHBORS) {
            neighbor_bss_t *neighbor = &res->neighbors[res->num_neighbors];
            sscanf(src->ap_BSSID, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &neighbor->bssid[0],
                &neighbor->bssid[1], &neighbor->bssid[2], &neighbor->bssid[3], &neighbor->bssid[4],
                &neighbor->bssid[5]);
            strncpy(neighbor->ssid, src->ap_SSID, sizeof(ssid_t));
            neighbor->signal_strength = src->ap_SignalStrength;
            strncpy(neighbor->channel_bandwidth, src->ap_OperatingChannelBandwidth,
                EM_MAX_CHANNEL_BW_LEN);
            neighbor->bss_color = EM_BSS_COLOR_DEFAULT;
            neighbor->bss_load_element_present = 0;

            /* Initialize to defaults to avoid stale/uninitialized data */
            neighbor->channel_utilization = 0;
            neighbor->station_count = 0;

            /*
             * Populate channel utilization, Station count
             * only if the bss load element is present.
             */
            if (src->bss_load_element_present) {
                neighbor->bss_load_element_present = src->bss_load_element_present;
                neighbor->channel_utilization = src->ap_ChannelUtilization;
                neighbor->station_count = src->ap_StaCount;
            }
            res->num_neighbors++;
            wifi_util_dbg_print(WIFI_EM,
                "bss_color 0x%x ch_util %d bss_element_present %d sta_cnt %d for BSSID: %s SSID: "
                "%s\n",
                neighbor->bss_color, neighbor->channel_utilization,
                neighbor->bss_load_element_present, neighbor->station_count, src->ap_BSSID,
                src->ap_SSID);
        } else {
            wifi_util_error_print(WIFI_EM, "%s:%d : Maximum number of neighbors reached.\n",
                __func__, __LINE__);
        }
        res->aggregate_scan_duration = dwell_time;
        res->scan_type = EM_SCAN_TYPE_ACTIVE;
    }
    wifi_util_dbg_print(WIFI_EM, "%s:%d Scan results updated for radio mac : %s\n", __func__,
        __LINE__, to_mac_str(radio_mac, mac_str));

    return RETURN_OK;
}

static int em_publish_stats_data(channel_scan_response_t *scan_response)
{
    webconfig_subdoc_data_t *data;
    bus_error_t status;
    char eventName[MAX_EVENT_NAME_SIZE] = { 0 };
    webconfig_subdoc_type_t subdoc_type;
    time_t response_time;
    raw_data_t rdata;
    wifi_apps_mgr_t *apps_mgr = NULL;
    wifi_app_t *wifi_app = NULL;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d Error in allocation memory\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    memset(data, '\0', sizeof(webconfig_subdoc_data_t));
    data->u.decoded.collect_stats.stats = (struct channel_scan_response_t *)malloc(
        sizeof(channel_scan_response_t));
    if (data->u.decoded.collect_stats.stats == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d Error in allocating memory\n", __func__, __LINE__);
        free(data);
        return RETURN_ERR;
    }

    (void)time(&response_time);

    memcpy(data->u.decoded.collect_stats.stats, scan_response, sizeof(channel_scan_response_t));

    subdoc_type = webconfig_subdoc_type_em_channel_stats;
    snprintf(eventName, sizeof(eventName), "Device.WiFi.EM.ChannelScanReport");

    wifi_util_dbg_print(WIFI_EM, "%s:%d subdoc_type is %d and eventName is %s at %ld\n", __func__,
        __LINE__, subdoc_type, eventName, response_time);

    if (webconfig_encode(&ctrl->webconfig, data, subdoc_type) != webconfig_error_none) {
        wifi_util_error_print(WIFI_EM, "%s:%d Error in encoding channel scan stats\n", __func__,
            __LINE__);
        free(data->u.decoded.collect_stats.stats);
        free(data);
        return RETURN_ERR;
    }

    memset(&rdata, 0, sizeof(raw_data_t));
    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)data->u.encoded.raw;
    rdata.raw_data_len = strlen(data->u.encoded.raw) + 1;

    apps_mgr = &ctrl->apps_mgr;
    wifi_app = get_app_by_inst(apps_mgr, wifi_app_inst_easymesh);

    status = get_bus_descriptor()->bus_event_publish_fn(&wifi_app->ctrl->handle, eventName, &rdata);

    if (status != bus_error_success) {
        wifi_util_error_print(WIFI_EM, "%s:%d: bus: bus_event_publish_fn Event failed %d\n",
            __func__, __LINE__, status);
        free(data->u.encoded.raw);
        free(data->u.decoded.collect_stats.stats);
        free(data);
        return RETURN_ERR;
    }
    free(data->u.encoded.raw);
    free(data->u.decoded.collect_stats.stats);
    free(data);

    wifi_util_dbg_print(WIFI_EM, "%s:%d Scan results published\n", __func__, __LINE__);

    return RETURN_OK;
}

static int em_stop_neighbor_scan(wifi_provider_response_t *provider_response)
{
    wifi_monitor_data_t *data;
    unsigned int radio_index = provider_response->args.radio_index;

    data = (wifi_monitor_data_t *)malloc(sizeof(wifi_monitor_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: data allocation failed\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    wifi_util_dbg_print(WIFI_EM, "%s:%d: Radio index: %d\n", __func__, __LINE__, radio_index);

    memset(data, 0, sizeof(wifi_monitor_data_t));

    data->u.mon_stats_config.args.radio_index = radio_index;
    data->u.mon_stats_config.interval_ms = EM_NEIGBOUR_SCAN_INTERVAL_MSEC;
    data->u.mon_stats_config.args.scan_mode = provider_response->args.scan_mode;
    data->u.mon_stats_config.inst = wifi_app_inst_easymesh;
    data->u.mon_stats_config.req_state = mon_stats_request_state_stop;
    data->u.mon_stats_config.start_immediately = false;
    data->u.mon_stats_config.delay_provider_sec = EM_NEIGBOUR_SCAN_PROVIDER_DELAY_SEC;

    config_em_neighbour_scan(data, radio_index);

    if (NULL != data) {
        free(data);
        data = NULL;
    }
    return RETURN_OK;
}

static inline bool ssid_in_local_list(const char *ssid, char ssid_list[][MAX_SSID_LEN],
    int ssid_count)
{
    if (!ssid || ssid[0] == '\0') {
        return false;
    }

    for (int i = 0; i < ssid_count; i++) {
        if (strcmp(ssid, ssid_list[i]) == 0) {
            return true;
        }
    }
    return false;
}

static int get_vap_ssid_list(char ssid_list[MAX_LOCAL_SSIDS][MAX_SSID_LEN])
{
    unsigned int num_of_radios = getNumberRadios();
    wifi_vap_info_map_t *vap_map;
    int count = 0;

    for (unsigned int r = 0; r < num_of_radios && count < MAX_LOCAL_SSIDS; r++) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(r);
        if (!vap_map) {
            continue;
        }

        for (unsigned int v = 0; v < vap_map->num_vaps && count < MAX_LOCAL_SSIDS; v++) {

            const char *ssid = get_vap_ssid(&vap_map->vap_array[v]);
            if (!ssid || ssid[0] == '\0') {
                continue;
            }

            // Avoid duplicates
            if (!ssid_in_local_list(ssid, ssid_list, count)) {
                snprintf(ssid_list[count++], MAX_SSID_LEN, "%s", ssid);
                wifi_util_dbg_print(WIFI_EM, "%s:%d Cached local SSID: %s\n", __func__, __LINE__,
                    ssid);
            }
        }
    }

    return count;
}

static int calculate_preference(const wifi_neighbor_ap2_t *src)
{
    int pref_score = 0;

    // Reject very weak APs
    if (src->ap_SignalStrength < -80)
        return 0;

    // RSSI
    pref_score += (src->ap_SignalStrength + 100);

    // Prefer 5GHz only if signal is decent
    if (src->ap_freq >= 5000 && src->ap_SignalStrength > -70)
        pref_score += 20;

    // Channel utilization
    pref_score -= (src->ap_ChannelUtilization / 2);

    // Noise handling
    if (src->ap_Noise < 0)
        pref_score -= (src->ap_Noise + 100) / 5;

    // Clamp
    if (pref_score > 255)
        pref_score = 255;
    if (pref_score < 0)
        pref_score = 0;

    return pref_score;
}

static int compare_pref(const void *a, const void *b)
{
    const neighbor_with_opclass_t *e1 = a;
    const neighbor_with_opclass_t *e2 = b;

    if (e2->score > e1->score)
        return 1;
    if (e2->score < e1->score)
        return -1;
    return 0;
}

static int em_process_neighbour_data(wifi_provider_response_t *provider_response)
{
    channel_scan_response_t scan_response;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    wifi_util_dbg_print(WIFI_EM, "%s:%d: Processing neighbour stats data\n", __func__, __LINE__);

    if (wifi_mgr == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: wifi_mgr or chan_scan_data is NULL\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }

    if (em_prepare_scan_response_data(provider_response, &scan_response) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d Prepare neighbour scan response failed\r\n", __func__,
            __LINE__);

        // If BTM is pending, send empty BTM request
        if (g_btm_pending_valid) {
            em_btm_req_ctrl_msg_t *btm = &g_pending_btm;
            btm->num_neighbors = 0;
            btm->neighbor_list_present = false;

            push_event_to_ctrl_queue(btm, sizeof(em_btm_req_ctrl_msg_t), wifi_event_type_command,
                wifi_event_type_send_btm_req, NULL);

            wifi_util_info_print(WIFI_EM,
                "%s:%d BTM Request sent with empty neighbor list (scan failed)\n", __func__,
                __LINE__);

            g_btm_pending_valid = false;
            return RETURN_OK;
        }
        return RETURN_ERR;
    }

    if (g_btm_pending_valid) {
        em_btm_req_ctrl_msg_t *btm = &g_pending_btm;
        char local_ssids[MAX_LOCAL_SSIDS][MAX_SSID_LEN];
        int local_ssid_count = get_vap_ssid_list(local_ssids);

        // Populate neighbors[]
        for (uint32_t i = 0; i < scan_response.num_results && btm->num_neighbors < EM_MAX_NEIGHBORS;
             i++) {
            channel_scan_result_t *res = &scan_response.results[i];

            for (UINT n_idx = 0;
                 n_idx < res->num_neighbors && btm->num_neighbors < EM_MAX_NEIGHBORS; n_idx++) {
                neighbor_bss_t *bss = &res->neighbors[n_idx];

                if (!ssid_in_local_list(bss->ssid, local_ssids, local_ssid_count)) {
                    continue;
                }

                neighbor_with_opclass_t n_local;
                memset(&n_local, 0, sizeof(n_local));

                wifi_neighbor_ap2_t *n = &n_local.base;
                to_mac_str(bss->bssid, n->ap_BSSID);
                snprintf(n->ap_SSID, sizeof(n->ap_SSID), "%s", bss->ssid);
                n->ap_Channel = res->channel;
                n->ap_Noise = res->noise;
                n->ap_SignalStrength = bss->signal_strength;
                n->ap_ChannelUtilization = res->utilization;
                n_local.opClass = res->operating_class;
                snprintf(n->ap_OperatingChannelBandwidth, sizeof(n->ap_OperatingChannelBandwidth),
                    "%s", bss->channel_bandwidth);
                n_local.score = calculate_preference(&n_local.base);
                btm->neighbors[btm->num_neighbors] = n_local;
                btm->num_neighbors++;
            }
        }

        btm->neighbor_list_present = (btm->num_neighbors > 0);

        if (btm->num_neighbors > 0) {
            g_pending_btm.request_mode = 0x01;
        }

        if (btm->num_neighbors > 0) {
            qsort(btm->neighbors, btm->num_neighbors, sizeof(neighbor_with_opclass_t),
                compare_pref);
        }

        // Push only the BTM request event
        push_event_to_ctrl_queue(btm, sizeof(em_btm_req_ctrl_msg_t), wifi_event_type_command,
            wifi_event_type_send_btm_req, NULL);

        wifi_util_info_print(WIFI_EM, "%s:%d BTM Request sent with %u neighbors\n", __func__,
            __LINE__, btm->num_neighbors);

        // Clear BTM pending state
        g_btm_pending_valid = false;

        // Stop scan explicitly if needed
        em_stop_neighbor_scan(provider_response);
        return RETURN_OK;
    }

    if (em_publish_stats_data(&scan_response) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d Publishing neighbour stats data failed\r\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }

    em_stop_neighbor_scan(provider_response);

    return RETURN_OK;
}

static int em_process_chan_stats_data(wifi_provider_response_t *provider_response)
{
    radio_chan_data_t *chan_scan_data = NULL;
    chan_scan_data = (radio_chan_data_t *)provider_response->stat_pointer;

    if (chan_scan_data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: chan_scan_data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    unsigned int radio_index = provider_response->args.radio_index;
    wifi_util_dbg_print(WIFI_EM, "%s:%d radio_index : %d stats_array_size : %d\r\n", __func__,
        __LINE__, radio_index, provider_response->stat_array_size);

    if (provider_response->stat_array_size <= 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d: provider response is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    for (unsigned int count = 0; count < provider_response->stat_array_size; count++) {
        wifi_util_dbg_print(WIFI_EM,
            "%s:%d: radio_index : %d channel_num : %d ch_utilization : %d "
            "ch_utilization_total:%lld\r\n",
            __func__, __LINE__, radio_index, chan_scan_data[count].ch_number,
            chan_scan_data[count].ch_utilization, chan_scan_data[count].ch_utilization_total);
    }

    // ToDo the implementation later.

    return RETURN_OK;
}

int vap_stats_response(wifi_provider_response_t *provider_response)
{
    unsigned int radio_index = provider_response->args.radio_index;
    unsigned int vap_index = provider_response->args.vap_index;
    vap_traffic_stats_t *vap_stats = (vap_traffic_stats_t *)provider_response->stat_pointer;
    int arr_vap_index = -1;
    int i;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    if (radio_index >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid radio index %d\n", __func__, __LINE__,
            radio_index);
        return RETURN_ERR;
    }

    if (wifi_mgr == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d Mgr object is NULL \r\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (provider_response->stat_array_size <= 0 || vap_stats == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: No VAP stats data\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    for (i = 0; i < MAX_NUM_VAP_PER_RADIO; i++) {
        if (vap_index ==
            (unsigned int)em_ap_metrics_report_cache.radio_report[radio_index]
                .ap_data[i]
                .vap_index) {
            arr_vap_index = i;
            break;
        }
    }

    if (arr_vap_index == -1) {
        wifi_util_error_print(WIFI_EM, "%s:%d: No arr_vap_index\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    ap_metrics_data_t *ap_data =
        &em_ap_metrics_report_cache.radio_report[radio_index].ap_data[arr_vap_index];
    ap_data->ap_metrics.unicast_bytes_sent = vap_stats->ssid_UnicastBytesSent;
    ap_data->ap_metrics.unicast_bytes_rcvd = vap_stats->ssid_UnicastBytesReceived;
    ap_data->ap_metrics.multicast_bytes_sent = vap_stats->ssid_MulticastBytesSent;
    ap_data->ap_metrics.multicast_bytes_rcvd = vap_stats->ssid_MulticastBytesReceived;
    ap_data->ap_metrics.broadcast_bytes_sent = vap_stats->ssid_BroadcastBytesSent;
    ap_data->ap_metrics.broadcast_bytes_rcvd = vap_stats->ssid_BroadcastBytesReceived;
    wifi_util_dbg_print(WIFI_EM,
        "%s:%d: Stored VAP traffic stats for vap_index %d arr_vap_index %d radio index %d \n",
        __func__, __LINE__, vap_index, arr_vap_index, radio_index);

    /*
     * TODO: ESP AC BE parameters are currently hard-coded as no HAL API is
     * available to retrieve real values. These defaults were chosen as follows:
     *   - access_category = 1  (AC_BE)
     *   - data_format     = 3  (A-MSDU aggregation)
     *   - ba_window       = 7  (BA window size 64)
     *   - airtime_fraction= 255 (100%)
     *   - ppdu_duration   = 0  (unknown)
     *
     * Once a HAL API is available, replace the hard-coded values with real
     * measurements and set inc_esp_ac_be accordingly.
     */
    int access_category = 1; // 3 bit
    int data_format = 3; // 2 bit
    int ba_window = 7; // 3 bit
    int airtime_fraction = 255; // 8 bit
    int ppdu_duration = 0; // 8 bit
    // Bit-level packing (24 bit int)
    int esp_ac_be = 0;
    esp_ac_be |= (access_category & 0x07) << 21;
    esp_ac_be |= (data_format & 0x03) << 19;
    esp_ac_be |= (ba_window & 0x07) << 16;
    esp_ac_be |= (airtime_fraction & 0xFF) << 8;
    esp_ac_be |= (ppdu_duration & 0xFF);

    ap_data->ap_metrics.inc_esp_ac_be = 1;
    ap_data->ap_metrics.esp_ac_be = esp_ac_be;
    return RETURN_OK;
}

static unsigned char em_survey_fraction(unsigned long long delta, unsigned long long total)
{
    unsigned long long frac;

    if (total == 0) {
        return 0;
    }
    frac = (delta * 255) / total;
    return (frac > 255) ? 255 : (unsigned char)frac;
}

static int radio_chan_stats_response(wifi_provider_response_t *provider_response)
{
    int radio_index = -1;
    unsigned int count = 0;
    radio_chan_data_t *channel_stats = NULL;
    radio_interface_mapping_t *radio_iface_map = NULL;
    rdk_wifi_radio_t *radio = NULL;
    wifi_vap_info_map_t *vap_map = NULL;
    ap_metrics_data_t *ap_data = NULL;
    ap_metrics_t *ap_metrics = NULL;
    wifi_vap_info_t *vap = NULL;
    mac_addr_t radio_mac;
    mac_addr_str_t radio_str;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;
    unsigned int k = 0;
    radio_metrics_t *radio_metrics = NULL;
    em_chan_survey_prev_t *survey_prev = NULL;
    unsigned long long d_total = 0, d_tx = 0, d_self = 0, d_rx = 0, d_busy = 0;
    int anpi = 0;
    unsigned char util255 = 0;

    radio_index = provider_response->args.radio_index;
    if (radio_index >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid radio index %d\n", __func__, __LINE__,
            radio_index);
        return RETURN_ERR;
    }

    if (provider_response->stat_array_size <= 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d: provider_response is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    radio = find_radio_config_by_index(radio_index);
    if (radio == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: NULL Pointer\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    vap_map = &radio->vaps.vap_map;
    if (vap_map == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: NULL Pointer\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    channel_stats = (radio_chan_data_t *)provider_response->stat_pointer;

    wifi_util_dbg_print(WIFI_EM, "%s:%d radio_index : %d stats_array_size : %d\r\n", __func__,
        __LINE__, radio_index, provider_response->stat_array_size);

    for (count = 0; count < provider_response->stat_array_size; count++) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d count : %d ch_utilization_busy_tx: %d\r\n", __func__,
            __LINE__, count, channel_stats[count].ch_utilization_busy_tx);
        wifi_util_dbg_print(WIFI_EM, "%s:%d count : %d ch_utilization_busy_self: %d\r\n", __func__,
            __LINE__, count, channel_stats[count].ch_utilization_busy_self);
        wifi_util_dbg_print(WIFI_EM, "%s:%d count : %d ch_utilization_total: %d\r\n", __func__,
            __LINE__, count, channel_stats[count].ch_utilization_total);
        wifi_util_dbg_print(WIFI_EM, "%s:%d count : %d ch_utilization_busy: %d\r\n", __func__,
            __LINE__, count, channel_stats[count].ch_utilization_busy);
        wifi_util_dbg_print(WIFI_EM, "%s:%d count : %d ch_utilization_busy_rx: %d\r\n", __func__,
            __LINE__, count, channel_stats[count].ch_utilization_busy_rx);
        wifi_util_dbg_print(WIFI_EM, "%s:%d count : %d ch_utilization_busy_ext: %d\r\n", __func__,
            __LINE__, count, channel_stats[count].ch_utilization_busy_ext);

        for (k = 0;
             k < (sizeof(wifi_prop->radio_interface_map) / sizeof(radio_interface_mapping_t));
             k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == (unsigned int)radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }

        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_EM, "%s:%d: Unable to find the interface map entry\n",
                __func__, __LINE__);
            return RETURN_ERR;
        }

        mac_address_from_name(radio_iface_map->interface_name, radio_mac);
        to_mac_str(radio_mac, radio_str);

        wifi_util_dbg_print(WIFI_EM, "%s:%d radio mac: %s\r\n", __func__, __LINE__, radio_str);

        radio_metrics = &em_ap_metrics_report_cache.radio_report[radio_index].radio_metrics;
        memcpy(radio_metrics->ruid, radio_mac, sizeof(mac_addr_t));

        /* EasyMesh wants 1/255 fractions of the window; the HAL counters are
         * cumulative, so use the delta. First sample, channel change or counter
         * reset reports 0. */
        survey_prev = &em_chan_survey_prev[radio_index];
        if (survey_prev->total != 0 && survey_prev->chan == channel_stats[count].ch_number &&
            channel_stats[count].ch_utilization_total > survey_prev->total &&
            channel_stats[count].ch_utilization_busy >= survey_prev->busy &&
            channel_stats[count].ch_utilization_busy_tx >= survey_prev->busy_tx &&
            channel_stats[count].ch_utilization_busy_self >= survey_prev->busy_self &&
            channel_stats[count].ch_utilization_busy_rx >= survey_prev->busy_rx) {
            d_total = channel_stats[count].ch_utilization_total - survey_prev->total;
            d_tx = channel_stats[count].ch_utilization_busy_tx - survey_prev->busy_tx;
            d_self = channel_stats[count].ch_utilization_busy_self - survey_prev->busy_self;
            d_rx = channel_stats[count].ch_utilization_busy_rx - survey_prev->busy_rx;
            d_busy = channel_stats[count].ch_utilization_busy - survey_prev->busy;

            radio_metrics->transmit = em_survey_fraction(d_tx, d_total);
            radio_metrics->receive_self = em_survey_fraction(d_self, d_total);
            /*
             * RX other: the fraction of the measurement window during which the AP's radio was
             * receiving frames that are not from the AP's own associated stations. That is: all RX
             * minus own RX time = busy_rx − busy_self.
             */
            radio_metrics->receive_other = em_survey_fraction((d_rx > d_self) ? (d_rx - d_self) : 0,
                d_total);
            /* Some drivers exclude own TX from busy, so cover at least TX+RX. */
            util255 = em_survey_fraction((d_busy > d_tx + d_rx) ? d_busy : d_tx + d_rx, d_total);
        } else {
            radio_metrics->transmit = 0;
            radio_metrics->receive_self = 0;
            radio_metrics->receive_other = 0;
            util255 = 0;
        }
        survey_prev->chan = channel_stats[count].ch_number;
        survey_prev->total = channel_stats[count].ch_utilization_total;
        survey_prev->busy = channel_stats[count].ch_utilization_busy;
        survey_prev->busy_tx = channel_stats[count].ch_utilization_busy_tx;
        survey_prev->busy_self = channel_stats[count].ch_utilization_busy_self;
        survey_prev->busy_rx = channel_stats[count].ch_utilization_busy_rx;

        /* ANPI: 0..220 in steps of 0.5 dB starting at -110 dBm. */
        anpi = (channel_stats[count].ch_noise + 110) * 2;
        if (anpi < 0) {
            anpi = 0;
        } else if (anpi > 220) {
            anpi = 220;
        }
        radio_metrics->noise = (unsigned char)anpi;

        // now save radio channel util for each vap
        for (unsigned j = 0; j < radio->vaps.num_vaps; j++) {
            vap = &vap_map->vap_array[j];
            if (vap == NULL) {
                wifi_util_dbg_print(WIFI_EM, "%s:%d NULL VAP\r\n", __func__, __LINE__);
                continue;
            }

            // very first time update of the cache
            if ((em_ap_metrics_report_cache.radio_report[radio_index].ap_data[j].vap_index >= 0) &&
                (memcmp(em_ap_metrics_report_cache.radio_report[radio_index]
                            .ap_data[j]
                            .ap_metrics.bssid,
                     vap->u.bss_info.bssid, sizeof(mac_addr_t)) != 0)) {
                ap_data = &em_ap_metrics_report_cache.radio_report[radio_index].ap_data[j];
                ap_data->vap_index = vap->vap_index;

                ap_metrics = &ap_data->ap_metrics;
                if (ap_metrics != NULL) {
                    ap_metrics->channel_util = util255;
                } else {
                    wifi_util_dbg_print(WIFI_EM,
                        "%s:%d ap metrics report data update to cache error\r\n", __func__,
                        __LINE__);
                }

                wifi_util_dbg_print(WIFI_EM, "%s:%d AP METRICS REPORT cache array Updated\n",
                    __func__, __LINE__);
            } else {
                ap_data = &em_ap_metrics_report_cache.radio_report[radio_index].ap_data[j];
                if ((unsigned int)ap_data->vap_index != vap->vap_index) {
                    wifi_util_dbg_print(WIFI_EM, "%s:%d vap index not mathing %d\r\n", __func__,
                        __LINE__, vap->vap_index);
                    continue;
                }

                ap_metrics = &ap_data->ap_metrics;
                if (ap_metrics != NULL) {
                    ap_metrics->channel_util = util255;
                } else {
                    wifi_util_dbg_print(WIFI_EM,
                        "%s:%d ap metrics report data update to cache error\r\n", __func__,
                        __LINE__);
                }

                wifi_util_dbg_print(WIFI_EM,
                    "%s:%d AP METRICS REPORT cache array Updated for rad:%d and vap:%d into cache "
                    "index:%d\n",
                    __func__, __LINE__, radio_index, vap->vap_index, j);
            }
        }
    }

    wifi_util_dbg_print(WIFI_EM, "%s:%d Process of radio chann stats response complete\r\n",
        __func__, __LINE__);

    return RETURN_OK;
}

int em_handle_monitor_provider_response(wifi_app_t *app, wifi_event_t *event)
{
    wifi_provider_response_t *provider_response;
    provider_response = (wifi_provider_response_t *)event->u.provider_response;
    int ret = RETURN_ERR;

    if (provider_response == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: input event is NULL\r\n", __func__, __LINE__);
        return ret;
    }

    switch (provider_response->args.app_info) {

    case em_app_event_type_assoc_stats_rcpi_monitor:
    case em_app_event_type_assoc_dev_stats_periodic:
        ret = em_assoc_client_response(app, provider_response);
        break;
    case em_app_event_type_neighbor_stats:
        ret = em_process_neighbour_data(provider_response);
        break;
    case em_app_event_type_chan_stats:
        ret = em_process_chan_stats_data(provider_response);
        break;
    case em_app_event_type_ap_metrics_rad_chan_stats:
        ret = radio_chan_stats_response(provider_response);
        break;
    case em_app_event_type_vap_stats_periodic:
        ret = vap_stats_response(provider_response);
        break;
    default:
        wifi_util_error_print(WIFI_EM, "%s:%d: event not handle[%d]\r\n", __func__, __LINE__,
            provider_response->args.app_info);
    }

    return ret;
}

int handle_sta_client_info(wifi_app_t *app, void *data)
{
    sta_client_info_t *sta_info = (sta_client_info_t *)data;
    char client_mac[32] = { 0 };
    sta_client_info_t *cli_data = NULL;

    if (sta_info == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d sta_info is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    to_mac_str(sta_info->mac_addr, client_mac);

    cli_data = (sta_client_info_t *)hash_map_get(client_type_info.sta_client_type.client_type_map,
        client_mac);
    if (cli_data == NULL) {
        cli_data = (sta_client_info_t *)malloc(sizeof(sta_client_info_t));
        if (cli_data == NULL) {
            wifi_util_error_print(WIFI_EM, "%s:%d alloc failed for client type cache\n", __func__,
                __LINE__);
            return RETURN_ERR;
        }
        memset(cli_data, 0, sizeof(sta_client_info_t));
        memcpy(cli_data->mac_addr, sta_info->mac_addr, sizeof(mac_address_t));
        memcpy(cli_data->client_type, sta_info->client_type, sizeof(cli_data->client_type));
        cli_data->client_type[sizeof(cli_data->client_type) - 1] = '\0';

        hash_map_put(client_type_info.sta_client_type.client_type_map, strdup(client_mac),
            cli_data);
        wifi_util_dbg_print(WIFI_EM, "%s:%d Client Type Updated to stats cache [%s]\n", __func__,
            __LINE__, cli_data->client_type);
    } else {
        /* Refresh existing cache entry to avoid stale client type values. */
        strncpy((char *)cli_data->client_type, (const char *)sta_info->client_type,
            sizeof(cli_data->client_type) - 1);
        cli_data->client_type[sizeof(cli_data->client_type) - 1] = '\0';
    }

    return RETURN_OK;
}

/* Maximum size of the WIFI_EM_FAILED_CONNECTION JSON payload (bytes, including NUL).
 * Worst case:
 * {"bssid":"XX:XX:XX:XX:XX:XX","sta_mac":"XX:XX:XX:XX:XX:XX","status":65535,"reason":65535} = 2*17
 * (MACs) + 2*5 (uint16 digits) + 49 (fixed JSON syntax) + 1 (NUL) = 94 bytes; 128 gives headroom.
 */
#define EM_FAILED_CONN_JSON_MAX 128

static int em_publish_failed_connection(const wifi_em_failed_conn_t *fc)
{
    wifi_ctrl_t *wifi_ctrl = get_wifictrl_obj();
    raw_data_t rdata = { 0 };
    mac_addr_str_t bssid_str, sta_str;
    char json_buf[EM_FAILED_CONN_JSON_MAX];
    int n;
    bus_error_t rc;

    to_mac_str((unsigned char *)fc->bssid, bssid_str);
    to_mac_str((unsigned char *)fc->sta_mac, sta_str);

    n = snprintf(json_buf, sizeof(json_buf),
        "{\"bssid\":\"%s\",\"sta_mac\":\"%s\",\"status\":%u,\"reason\":%u}", bssid_str, sta_str,
        (unsigned int)fc->status, (unsigned int)fc->reason);
    if (n < 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d: snprintf failed (n=%d)\n", __func__, __LINE__, n);
        return RETURN_ERR;
    } else if (n >= (int)sizeof(json_buf)) {
        wifi_util_error_print(WIFI_EM, "%s:%d: JSON truncated (n=%d, max=%zu)\n", __func__,
            __LINE__, n, sizeof(json_buf));
        return RETURN_ERR;
    }

    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)json_buf;
    rdata.raw_data_len = (size_t)n + 1;

    rc = get_bus_descriptor()->bus_event_publish_fn(&wifi_ctrl->handle, WIFI_EM_FAILED_CONNECTION,
        &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_EM, "%s:%d: bus_event_publish_fn failed rc=%d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

static int em_handle_failed_connection(wifi_app_t *app, void *arg)
{
    sta_fail_data_t sd;
    wifi_vap_info_t *vap_info;
    wifi_em_failed_conn_t fc;
    mac_addr_str_t sta_str, bss_str;

    (void)app;

    if (arg == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: NULL arg\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    /* Copy from the event-queue buffer into an aligned local before field access. */
    memcpy(&sd, arg, sizeof(sd));

    vap_info = getVapInfo(sd.ap_index);
    if (vap_info == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: getVapInfo failed for ap_index=%d\n", __func__,
            __LINE__, sd.ap_index);
        return RETURN_ERR;
    }

    memset(&fc, 0, sizeof(fc));
    memcpy(fc.bssid, vap_info->u.bss_info.bssid, sizeof(fc.bssid));
    memcpy(fc.sta_mac, sd.sta_mac, sizeof(fc.sta_mac));
    fc.status = sd.status;
    fc.reason = sd.reason;

    to_mac_str(fc.bssid, bss_str);
    to_mac_str(fc.sta_mac, sta_str);
    wifi_util_dbg_print(WIFI_EM, "%s:%d: failed_connection bssid=%s sta=%s status=%u reason=%u\n",
        __func__, __LINE__, bss_str, sta_str, (unsigned int)fc.status, (unsigned int)fc.reason);

    return em_publish_failed_connection(&fc);
}

/* Non MLO clients worst case is ~400 bytes: 2*17 (MACs) + 7 uint64 counters (20 digits each) + fixed JSON syntax.
 * Client MLD disassociation stats includes Affiliated STA Metrics TLV.
 * Each affiliated link adds ~230 bytes; allow up to one link per radio. */
#define EM_DISASSOC_STATS_JSON_MAX (512 + MAX_NUM_RADIOS * 256)

/* Appends formatted text; sets len to size on error or truncation. */
static void em_json_append(char *buf, size_t size, size_t *len, const char *fmt, ...)
{
    va_list ap;
    int w;

    if (*len >= size) {
        return;
    }
    va_start(ap, fmt);
    w = vsnprintf(buf + *len, size - *len, fmt, ap);
    va_end(ap);
    *len = (w < 0 || (size_t)w >= size - *len) ? size : *len + (size_t)w;
}

static int em_publish_client_disassoc_stats(const wifi_vap_info_t *vap_info,
    const wifi_associated_dev3_t *dev3, int reason, const em_mld_disassoc_stats_t *mld)
{
    wifi_ctrl_t *wifi_ctrl = get_wifictrl_obj();
    raw_data_t rdata = { 0 };
    mac_addr_str_t bssid_str, sta_str, link_str;
    char json_buf[EM_DISASSOC_STATS_JSON_MAX];
    /* Traffic Stats TLV values */
    unsigned long long bytes_sent = 0, bytes_received = 0, packets_sent = 0, packets_received = 0;
    unsigned long long tx_errors = 0, rx_errors = 0, retrans_count = 0;
    unsigned int num_entries = (mld == NULL) ? 1 : mld->num_links;
    unsigned int i;
    size_t len = 0;
    bus_error_t rc;

    to_mac_str((unsigned char *)vap_info->u.bss_info.bssid, bssid_str);
    to_mac_str((unsigned char *)dev3->cli_MACAddress, sta_str);

    /* MLD traffic totals include all links; non-MLO clients have one entry. */
    for (i = 0; i < num_entries; i++) {
        const wifi_associated_dev3_t *entry = (mld == NULL) ? dev3 : &mld->links[i].dev3;

        bytes_sent += entry->cli_BytesSent;
        bytes_received += entry->cli_BytesReceived;
        packets_sent += entry->cli_PacketsSent;
        packets_received += entry->cli_PacketsReceived;
        tx_errors += entry->cli_ErrorsSent;
        rx_errors += entry->cli_RxErrors;
        retrans_count += entry->cli_RetransCount;
    }

    em_json_append(json_buf, sizeof(json_buf), &len,
        "{\"Version\":\"1.0\",\"SubDocName\":\"ClientDisassocStats\","
        "\"BSSID\":\"%s\",\"STA MacAddress\":\"%s\",\"Reason Code\":%u,"
        "\"Traffic Stats\":{\"BytesSent\":%llu,\"BytesReceived\":%llu,"
        "\"PacketsSent\":%llu,\"PacketsReceived\":%llu,\"TxPacketsErrors\":%llu,"
        "\"RxPacketsErrors\":%llu,\"RetransmissionCount\":%llu},"
        "\"Affiliated STA Metrics\":[",
        bssid_str, sta_str, (unsigned int)reason, bytes_sent, bytes_received,
        packets_sent, packets_received, tx_errors, rx_errors, retrans_count);

    /* Add one entry per MLD link; non-MLO clients have none. */
    for (i = 0; mld != NULL && i < mld->num_links; i++) {
        const wifi_associated_dev3_t *link = &mld->links[i].dev3;

        to_mac_str((unsigned char *)mld->links[i].link_mac, link_str);
        em_json_append(json_buf, sizeof(json_buf), &len,
            "%s{\"STA MacAddress\":\"%s\",\"BytesSent\":%llu,\"BytesReceived\":%llu,"
            "\"PacketsSent\":%llu,\"PacketsReceived\":%llu,\"TxPacketsErrors\":%llu}",
            (i == 0) ? "" : ",", link_str, (unsigned long long)link->cli_BytesSent,
            (unsigned long long)link->cli_BytesReceived,
            (unsigned long long)link->cli_PacketsSent,
            (unsigned long long)link->cli_PacketsReceived,
            (unsigned long long)link->cli_ErrorsSent);
    }
    em_json_append(json_buf, sizeof(json_buf), &len, "]}");

    if (len >= sizeof(json_buf)) {
        wifi_util_error_print(WIFI_EM, "%s:%d: JSON does not fit in %zu bytes\n", __func__,
            __LINE__, sizeof(json_buf));
        return RETURN_ERR;
    }

    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)json_buf;
    rdata.raw_data_len = len + 1;

    rc = get_bus_descriptor()->bus_event_publish_fn(&wifi_ctrl->handle,
        WIFI_EM_CLIENT_DISASSOC_STATS, &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_EM, "%s:%d: bus_event_publish_fn failed rc=%d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

static int em_handle_disassoc_device(wifi_app_t *app, void *arg)
{
    assoc_dev_data_t *assoc_data = (assoc_dev_data_t *)arg;
    char client_mac[32];
    int vap_index = assoc_data->ap_index;
    char key[64] = { 0 };
    mac_addr_str_t sta_mac_str, bss_str;
    int i = 0;
    int radio_index = -1;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;
    int arr_vap_index = -1;
    wifi_vap_info_t *vap_info = NULL;
    wifi_associated_dev3_timestamp_t *stats = NULL;
    wifi_associated_dev3_t dev3;
    mac_address_t link_mac;
    em_mld_disassoc_stats_t mld = { 0 };
    int publish_ret = RETURN_OK;

    wifi_util_dbg_print(WIFI_EM, "%s:%d : Sta disassoc event \n", __func__, __LINE__);

    radio_index = get_radio_index_for_vap_index(wifi_prop, vap_index);
    if (radio_index == RETURN_ERR) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d could not find radio_index=%d for vap index = %d\n",
            __func__, __LINE__, radio_index, vap_index);
        return 0;
    }

    for (i = 0; i < MAX_NUM_VAP_PER_RADIO; i++) {
        wifi_util_dbg_print(WIFI_EM,
            "%s:%d vap_index=%d, radio_index=%d and cache[%d]'s Vap index = %d\n", __func__,
            __LINE__, vap_index, radio_index, i,
            em_ap_metrics_report_cache.radio_report[radio_index].ap_data[i].vap_index);
        if (vap_index ==
            em_ap_metrics_report_cache.radio_report[radio_index].ap_data[i].vap_index) {
            arr_vap_index = i;
            break;
        } else {
            arr_vap_index = -1;
        }
    }

    if (arr_vap_index == -1) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d Vap map not found\n", __func__, __LINE__, key);
        return RETURN_ERR;
    }

    vap_info = getVapInfo(vap_index);
    if (vap_info == NULL) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d Vap not found for vap index:%d\n", __func__, __LINE__,
            vap_index);
        return RETURN_ERR;
    }
    to_mac_str(vap_info->u.bss_info.bssid, bss_str);
    to_mac_str(assoc_data->dev_stats.cli_MACAddress, sta_mac_str);
    snprintf(key, 64, "%s@%s", bss_str, sta_mac_str);
    stats = (wifi_associated_dev3_timestamp_t *)hash_map_remove(
        em_ap_metrics_report_cache.radio_report[radio_index]
            .ap_data[arr_vap_index]
            .client_stats_map,
        key);
    memset(link_mac, 0, sizeof(link_mac));
    if (stats != NULL) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d: Sta Mac %s disassociated\n", __func__, __LINE__,
            sta_mac_str);

        /* Only a cached entry carries counters; removing it also reports each association once. */
        memcpy(&dev3, &stats->associated_dev3, sizeof(dev3));
        memcpy(link_mac, stats->link_mac, sizeof(link_mac));
        free(stats);
    } else {
        /* The departure event does not carry the MLD identity. A cached sibling link means this
         * is a whole-MLD departure, so collect the siblings or they stay counted as live. */
        memcpy(&dev3, &assoc_data->dev_stats, sizeof(dev3));
        memcpy(dev3.cli_MLDAddr, dev3.cli_MACAddress, sizeof(mac_address_t));
        if (!em_collect_mld_disassoc_stats(&dev3, link_mac, &mld) || mld.num_links == 0) {
            wifi_util_error_print(WIFI_EM, "%s:%d: Sta Mac %s not present in hash map\n",
                __func__, __LINE__, sta_mac_str);
            return 0;
        }
        dev3.cli_MLDEnable = TRUE;
    }
    if (!dev3.cli_MLDEnable) {
        publish_ret = em_publish_client_disassoc_stats(vap_info, &dev3, assoc_data->reason, NULL);
    } else {
        if (!is_zero_mac(link_mac)) {
            /* Add the departing link's counters to this BSS's AP metrics. */
            em_accumulate_mld_traffic_stats(&em_ap_metrics_report_cache.radio_report[radio_index]
                               .ap_data[arr_vap_index].ap_metrics, &dev3);
        }
        /* The HAL event has only the MLD MAC, so use the cached link MAC. The links are already
         * collected when they were recovered from the siblings above. */
        if (mld.num_links == 0 && !em_collect_mld_disassoc_stats(&dev3, link_mac, &mld)) {
            publish_ret = RETURN_ERR;
        } else {
            publish_ret = em_publish_client_disassoc_stats(vap_info, &dev3, assoc_data->reason, &mld);
        }
    }
    if (publish_ret != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d: failed to publish %s\n", __func__, __LINE__,
            WIFI_EM_CLIENT_DISASSOC_STATS);
    }

    to_mac_str((unsigned char *)assoc_data->dev_stats.cli_MACAddress, client_mac);
    sta_client_info_t *t_sta_data = (sta_client_info_t *)hash_map_remove(
        client_type_info.sta_client_type.client_type_map, client_mac);

    if (t_sta_data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Mac %s not present in hash map\n", __func__,
            __LINE__, client_mac);
        return 0;
    }

    free(t_sta_data);

    return 0;
}

static int em_handle_sta_conn_status(wifi_app_t *app, void *data)
{
    rdk_sta_data_t *sta_data = (rdk_sta_data_t *)data;
    if (sta_data == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d: NULL STA data!\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    // Publish the whole rdk_sta_data_t
    wifi_ctrl_t *wifi_ctrl = get_wifictrl_obj();
    raw_data_t rdata = { 0 };
    rdata.raw_data.bytes = malloc(sizeof(rdk_sta_data_t));
    if (rdata.raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d: Could not allocate for rdk_sta_data_t\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }
    rdata.data_type = bus_data_type_bytes;
    memcpy(rdata.raw_data.bytes, sta_data, sizeof(rdk_sta_data_t));
    rdata.raw_data_len = sizeof(rdk_sta_data_t);
    char path[256] = { 0 };
    snprintf(path, sizeof(path), WIFI_EM_ASSOCIATION_STATUS);
    get_bus_descriptor()->bus_event_publish_fn(&wifi_ctrl->handle, path, &rdata);
    free(rdata.raw_data.bytes);
    return RETURN_OK;
}

int monitor_event_em(wifi_app_t *app, wifi_event_t *event)
{
    int ret = RETURN_ERR;

    if (event == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: input event is NULL\r\n", __func__, __LINE__);
        return ret;
    }

    switch (event->sub_type) {
    case wifi_event_monitor_provider_response:
        ret = em_handle_monitor_provider_response(app, event);
        break;

    default:
        wifi_util_error_print(WIFI_EM, "%s:%d: event not handle[%d]\r\n", __func__, __LINE__,
            event->sub_type);
        break;
    }

    return ret;
}

int em_generate_vap_mask_for_radio_index(unsigned int radio_index)
{
    rdk_wifi_vap_map_t *rdk_vap_map = NULL;
    unsigned int count = 0;
    rdk_vap_map = getRdkWifiVap(radio_index);
    if (rdk_vap_map == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: getRdkWifiVap failed for radio_index : %d\r\n",
            __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }
    for (count = 0; count < rdk_vap_map->num_vaps; count++) {
        if (!isVapSTAMesh(rdk_vap_map->rdk_vap_array[count].vap_index)) {
            em_client_assoc_stats[radio_index].req_stats_vap_mask |= (1
                << rdk_vap_map->rdk_vap_array[count].vap_index);
        }
    }

    return RETURN_OK;
}

int em_client_diag_config_to_monitor_queue(wifi_app_t *app, wifi_monitor_data_t *data,
    em_app_event_type_t app_etype)
{
    unsigned int vapArrayIndex = 0;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    wifi_event_route_t route;
    int radio_count = -1;
    int i = 0;

    em_route(&route);
    if (em_common_config_to_monitor_queue(data, &app->data.u.em_data.em_config) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d em Config creation failed %d\r\n", __func__, __LINE__,
            stats_type_client);
        return RETURN_ERR;
    }
    radio_count = app->data.u.em_data.em_config.radio_metrics_policies.radio_count;

    for (i = 0; i < radio_count; i++) {
        data[i].u.mon_stats_config.data_type = mon_stats_type_associated_device_stats;

        if (em_client_assoc_stats[data[i].u.mon_stats_config.args.radio_index].req_stats_vap_mask ==
            0) {
            if (em_generate_vap_mask_for_radio_index(data[i].u.mon_stats_config.args.radio_index) ==
                RETURN_ERR) {
                wifi_util_error_print(WIFI_EM,
                    "%s:%d em_generate_vap_mask_for_radio_index failed \r\n", __func__, __LINE__);
                return RETURN_ERR;
            }
        }

        switch (app_etype) {
        case em_app_event_type_assoc_stats_rcpi_monitor:
            // monitor stats every 10s for rcpi based link metrics sending
            // for rcpi based link metrics sending, dont bother interval. Just sample every 10s and
            // if crosses, send report to agent
            data[i].u.mon_stats_config.args.app_info = em_app_event_type_assoc_stats_rcpi_monitor;
            data->u.mon_stats_config.start_immediately = true;

            break;

        case em_app_event_type_assoc_dev_stats_periodic:
            data[i].u.mon_stats_config.args.app_info = em_app_event_type_assoc_dev_stats_periodic;
            /* Monitor validation rejects a zero interval, including for the stop request sent
             * when reporting is disabled; the stop is matched by key, not by interval. */
            data[i].u.mon_stats_config.interval_ms =
                (app->data.u.em_data.em_config.ap_metric_policy.interval > 0 ?
                        app->data.u.em_data.em_config.ap_metric_policy.interval : 1) * 1000;
            data->u.mon_stats_config.start_immediately = true;
            break;

        default:
            break;
        }

        // for each vap push the event to monitor queue
        for (vapArrayIndex = 0;
             vapArrayIndex < getNumberVAPsPerRadio(data[i].u.mon_stats_config.args.radio_index);
             vapArrayIndex++) {
            data[i].u.mon_stats_config.args.vap_index =
                wifi_mgr->radio_config[data[i].u.mon_stats_config.args.radio_index]
                    .vaps.rdk_vap_array[vapArrayIndex]
                    .vap_index;
            if (!isVapSTAMesh(data[i].u.mon_stats_config.args.vap_index)) {
                push_event_to_monitor_queue(data + i, wifi_event_monitor_data_collection_config,
                    &route);
            }
        }
    }

    return RETURN_OK;
}

static int ap_report_push_cb(em_ap_report_callback_arg_t *args)
{
    int rc = RETURN_OK;
    int radio_index = 0;
    em_policy_req_type_t policy_type = em_ap_metrics_report_cache.args.policy_type;
    webconfig_subdoc_data_t *data = NULL;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    em_vap_metrics_t *vap_report = NULL;
    wifi_associated_dev3_timestamp_t *stats = NULL;
    hash_map_t *client_stats_map;
    mac_addr_str_t bss_str, bss_str1;
    em_ap_metrics_report_t *ap_metrics_report = NULL;
    ap_metrics_t *ap_metrics = NULL;
    radio_metrics_t *rad_met = NULL;
    rdk_wifi_radio_t *radio = NULL;
    wifi_vap_info_map_t *vap_map = NULL;
    wifi_vap_info_t *vap_info = NULL;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    raw_data_t rdata;
    unsigned int j = 0, k = 0;
    int cache_vap_index = -1, cnt = 0;
    mac_addr_str_t radio_str;
    em_config_t *em_config = &args->app->data.u.em_data.em_config;
    int req_radio_count = em_config->radio_metrics_policies.radio_count;

    wifi_util_error_print(WIFI_EM, "%s:%d: requested radio count %d\n", __func__, __LINE__,
        req_radio_count);

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_EM,
            "%s: malloc failed to allocate webconfig_subdoc_data_t, size %d\n", __func__,
            sizeof(webconfig_subdoc_data_t));
        return -1;
    }

    memset(data, 0, sizeof(webconfig_subdoc_data_t));
    for (int i = 0; i < req_radio_count; i++) {
        radio_index = em_get_radio_index_from_mac(
            em_config->radio_metrics_policies.radio_metrics_policy[i].ruid);
        radio = find_radio_config_by_index(radio_index);
        if (radio == NULL) {
            wifi_util_error_print(WIFI_EM, "%s:%d: NULL Pointer of radio_index %d\n", __func__,
                __LINE__, radio_index);
            free(data);
            return RETURN_ERR;
        }
        vap_map = &radio->vaps.vap_map;

        wifi_util_error_print(WIFI_EM,
            "%s:%d:\n\n Scheduled AP report create task for radio_index %d with total vaps: %d\n",
            __func__, __LINE__, radio_index, radio->vaps.num_vaps);

        ap_metrics_report = &data->u.decoded.em_ap_metrics_report;
        ap_metrics_report->radio_reports[i].radio_index = radio_index;

        // Report is configured to arrive per radio
        // Consolidate all reports and send one report
        for (j = 0; j < radio->vaps.num_vaps && j < MAX_NUM_VAP_PER_RADIO; j++) {
            wifi_util_dbg_print(WIFI_EM, "%s:%d vap iterator: %d\n", __func__, __LINE__, j);
            vap_info = &vap_map->vap_array[j];
            if (vap_info == NULL) {
                continue;
            }
            cache_vap_index = -1;
            // now search in the count of max_num_vaps_per_radio stored in cache
            // search for this bss in the cache and prep the data
            for (k = 0; k < MAX_NUM_VAP_PER_RADIO; k++) {
                ap_metrics =
                    &em_ap_metrics_report_cache.radio_report[radio_index].ap_data[k].ap_metrics;
                to_mac_str(ap_metrics->bssid, bss_str1);
                wifi_util_dbg_print(WIFI_EM,
                    "%s:%d Cache's Vap Data at k=%d, radio %d's vapIndex:%d and ap_metrics vap "
                    "index: %d\n",
                    __func__, __LINE__, k, radio_index, vap_info->vap_index,
                    em_ap_metrics_report_cache.radio_report[radio_index].ap_data[k].vap_index);
                if (vap_info->vap_index ==
                    (unsigned int)em_ap_metrics_report_cache.radio_report[radio_index]
                        .ap_data[k]
                        .vap_index) {
                    // in em_cache_store, data is stored against the vapindex in the array
                    cache_vap_index = k;
                    break;
                }
            }

            if (cache_vap_index == -1) {
                wifi_util_dbg_print(WIFI_EM, "%s:%d Vap mapping not found for vap index: %d\n",
                    __func__, __LINE__, vap_info->vap_index);
                continue;
            }

            vap_report = &data->u.decoded.em_ap_metrics_report.radio_reports[i].vap_reports[j];
            vap_report->sta_traffic_stats = NULL;
            vap_report->sta_link_metrics = NULL;

            // index cannot be vap index below right for cache retrieval, have to search in the all
            // cache for each vaps and check vap index
            ap_metrics = &em_ap_metrics_report_cache.radio_report[radio_index]
                              .ap_data[cache_vap_index]
                              .ap_metrics;
            rdk_wifi_vap_info_t *rdk_vap_info =
                &wifi_mgr->radio_config[radio_index].vaps.rdk_vap_array[j];
            pthread_mutex_t *assoc_lock = rdk_vap_info->associated_devices_lock;

            if (assoc_lock != NULL) {
                pthread_mutex_lock(assoc_lock);
            }

            if (rdk_vap_info->associated_devices_map == NULL) {
                wifi_util_dbg_print(WIFI_EM,
                    "%s:%d: associated_devices_map is NULL for radio_index %d and vap_index %d\n",
                    __func__, __LINE__, radio_index, rdk_vap_info->vap_index);
                ap_metrics->num_of_assoc_stas = 0;
            } else {
                ap_metrics->num_of_assoc_stas = hash_map_count(
                    rdk_vap_info->associated_devices_map);
            }

            if (assoc_lock != NULL) {
                pthread_mutex_unlock(assoc_lock);
            }
            vap_report->sta_cnt = ap_metrics->num_of_assoc_stas;
            memcpy(ap_metrics->bssid, vap_info->u.bss_info.bssid, sizeof(bssid_t));
            memcpy(&vap_report->vap_metrics, ap_metrics, sizeof(ap_metrics_t));
            /* Add active links to the cached departed-link totals for this report. */
            client_stats_map = em_ap_metrics_report_cache.radio_report[radio_index]
                                   .ap_data[cache_vap_index].client_stats_map;
            for (stats = hash_map_get_first(client_stats_map); stats != NULL;
                 stats = hash_map_get_next(client_stats_map, stats)) {
                if (stats->associated_dev3.cli_MLDEnable) {
                    em_accumulate_mld_traffic_stats(&vap_report->vap_metrics,
                        &stats->associated_dev3);
                }
            }
            to_mac_str(vap_info->u.bss_info.bssid, bss_str);
            wifi_util_dbg_print(WIFI_EM,
                "%s:%d Creating AP Metrics Report for vap-array-index:%d for radio :%d, Vap index "
                ":%d, Vap mac: %s and cache_vap_index:%d\n",
                __func__, __LINE__, j, radio_index, vap_info->vap_index, bss_str, cache_vap_index);

            wifi_util_dbg_print(WIFI_EM, "%s:%d Assoc sta count:%d\n", __func__, __LINE__,
                ap_metrics->num_of_assoc_stas);

            switch (policy_type) {
            case em_ap_metrics_only:
                break;

            case em_ap_metrics_link:
                // wifi_util_dbg_print(WIFI_EM, "%s:%d Include Link metrics only\n", __func__,
                // __LINE__);
                vap_report->is_sta_link_metrics_enabled = true;
                if (vap_report->sta_cnt == 0) {
                    continue;
                }
                vap_report->sta_link_metrics = (per_sta_metrics_t *)malloc(
                    vap_report->sta_cnt * sizeof(per_sta_metrics_t));
                if (vap_report->sta_link_metrics == NULL) {
                    wifi_util_error_print(WIFI_EM, "%s:%d malloc failed for sta_link_metrics\n",
                        __func__, __LINE__);
                    vap_report->is_sta_link_metrics_enabled = false;
                    vap_report->sta_cnt = 0;
                    continue;
                }
                memset(vap_report->sta_link_metrics, 0,
                    vap_report->sta_cnt * sizeof(per_sta_metrics_t));
                stats = hash_map_get_first(em_ap_metrics_report_cache.radio_report[radio_index]
                                               .ap_data[cache_vap_index]
                                               .client_stats_map);
                cnt = 0;
                while ((stats != NULL) && (cnt < vap_report->sta_cnt)) {
                    prepare_sta_lins_metrics_data(&vap_report->sta_link_metrics[cnt], stats,
                        vap_info->vap_index);
                    stats = hash_map_get_next(em_ap_metrics_report_cache.radio_report[radio_index]
                                                  .ap_data[cache_vap_index]
                                                  .client_stats_map,
                        stats);
                    cnt++;
                }
                vap_report->sta_cnt = cnt;
                vap_report->vap_metrics.num_of_assoc_stas = cnt;

                break;
            case em_ap_metrics_traffic:
                // wifi_util_dbg_print(WIFI_EM, "%s:%d Include Sta Traffic Stats\n", __func__,
                // __LINE__);
                vap_report->is_sta_traffic_stats_enabled = true;
                if (vap_report->sta_cnt == 0) {
                    continue;
                }
                vap_report->sta_traffic_stats = (assoc_sta_traffic_stats_t *)malloc(
                    vap_report->sta_cnt * sizeof(assoc_sta_traffic_stats_t));
                if (vap_report->sta_traffic_stats == NULL) {
                    wifi_util_error_print(WIFI_EM, "%s:%d malloc failed for sta_traffic_stats\n",
                        __func__, __LINE__);
                    vap_report->is_sta_traffic_stats_enabled = false;
                    vap_report->sta_cnt = 0;
                    continue;
                }
                memset(vap_report->sta_traffic_stats, 0,
                    vap_report->sta_cnt * sizeof(assoc_sta_traffic_stats_t));

                stats = hash_map_get_first(em_ap_metrics_report_cache.radio_report[radio_index]
                                               .ap_data[cache_vap_index]
                                               .client_stats_map);
                cnt = 0;
                while ((stats != NULL) && (cnt < vap_report->sta_cnt)) {
                    prepare_sta_traffic_stats_data(&vap_report->sta_traffic_stats[cnt], stats);
                    stats = hash_map_get_next(em_ap_metrics_report_cache.radio_report[radio_index]
                                                  .ap_data[cache_vap_index]
                                                  .client_stats_map,
                        stats);
                    cnt++;
                }
                vap_report->sta_cnt = cnt;
                vap_report->vap_metrics.num_of_assoc_stas = cnt;
                break;

            case em_ap_metrics_link_and_traffic:
                wifi_util_dbg_print(WIFI_EM,
                    "%s:%d Inlcude both Sta Link metrics and Traffic Stats\n", __func__, __LINE__);
                vap_report->is_sta_link_metrics_enabled = true;
                vap_report->is_sta_traffic_stats_enabled = true;
                if (vap_report->sta_cnt == 0) {
                    continue;
                }
                vap_report->sta_link_metrics = (per_sta_metrics_t *)malloc(
                    vap_report->sta_cnt * sizeof(per_sta_metrics_t));
                vap_report->sta_traffic_stats = (assoc_sta_traffic_stats_t *)malloc(
                    vap_report->sta_cnt * sizeof(assoc_sta_traffic_stats_t));
                if ((vap_report->sta_link_metrics == NULL) ||
                    (vap_report->sta_traffic_stats == NULL)) {
                    wifi_util_error_print(WIFI_EM,
                        "%s:%d malloc failed for sta link/traffic metrics\n", __func__, __LINE__);
                    if (vap_report->sta_link_metrics != NULL) {
                        free(vap_report->sta_link_metrics);
                        vap_report->sta_link_metrics = NULL;
                    }
                    if (vap_report->sta_traffic_stats != NULL) {
                        free(vap_report->sta_traffic_stats);
                        vap_report->sta_traffic_stats = NULL;
                    }
                    vap_report->is_sta_link_metrics_enabled = false;
                    vap_report->is_sta_traffic_stats_enabled = false;
                    vap_report->sta_cnt = 0;
                    continue;
                }

                memset(vap_report->sta_link_metrics, 0,
                    vap_report->sta_cnt * sizeof(per_sta_metrics_t));
                memset(vap_report->sta_traffic_stats, 0,
                    vap_report->sta_cnt * sizeof(assoc_sta_traffic_stats_t));
                cnt = 0;

                stats = hash_map_get_first(em_ap_metrics_report_cache.radio_report[radio_index]
                                               .ap_data[cache_vap_index]
                                               .client_stats_map);
                while ((stats != NULL) && (cnt < vap_report->sta_cnt)) {
                    prepare_sta_traffic_stats_data(&vap_report->sta_traffic_stats[cnt], stats);
                    prepare_sta_lins_metrics_data(&vap_report->sta_link_metrics[cnt], stats,
                        vap_info->vap_index);
                    stats = hash_map_get_next(em_ap_metrics_report_cache.radio_report[radio_index]
                                                  .ap_data[cache_vap_index]
                                                  .client_stats_map,
                        stats);
                    cnt++;
                }
                vap_report->sta_cnt = cnt;
                vap_report->vap_metrics.num_of_assoc_stas = cnt;
                break;

            default:
                break;
            }
        }

        rad_met = &data->u.decoded.em_ap_metrics_report.radio_reports[i].radio_metrics;
        to_mac_str(em_ap_metrics_report_cache.radio_report[radio_index].radio_metrics.ruid,
            radio_str);
        wifi_util_dbg_print(WIFI_EM, "%s:%d radio mac: %s\r\n", __func__, __LINE__, radio_str);

        memcpy(rad_met->ruid,
            em_ap_metrics_report_cache.radio_report[radio_index].radio_metrics.ruid,
            sizeof(mac_addr_t));
        rad_met->noise = em_ap_metrics_report_cache.radio_report[radio_index].radio_metrics.noise;
        rad_met->transmit =
            em_ap_metrics_report_cache.radio_report[radio_index].radio_metrics.transmit;
        rad_met->receive_self =
            em_ap_metrics_report_cache.radio_report[radio_index].radio_metrics.receive_self;
        rad_met->receive_other =
            em_ap_metrics_report_cache.radio_report[radio_index].radio_metrics.receive_other;

        /* The encoder looks the radio up by radio_reports[i].radio_index, so the
         * config must sit at that slot, not at the policy position. */
        data->u.decoded.radios[radio_index] = wifi_mgr->radio_config[radio_index];
    }

    data->u.decoded.hal_cap = wifi_mgr->hal_cap;
    data->type = webconfig_subdoc_type_em_ap_metrics_report;

    ap_metrics_report->radio_count = req_radio_count;

    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_em_ap_metrics_report) ==
        webconfig_error_none) {
        wifi_util_info_print(WIFI_EM, "%s: ap report encoded successfully  \n", __FUNCTION__);
    } else {
        wifi_util_error_print(WIFI_EM, "%s:%d: ap report encoded failed\n", __func__, __LINE__);
        rc = RETURN_ERR;
        goto cleanup;
    }

    rdata.data_type = bus_data_type_string;
    rdata.raw_data.bytes = (void *)data->u.encoded.raw;
    rdata.raw_data_len = strlen(data->u.encoded.raw) + 1;

    rc = get_bus_descriptor()->bus_event_publish_fn(&args->app->ctrl->handle,
        WIFI_EM_AP_METRICS_REPORT, &rdata);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_EM, "%s:%d: bus: bus_event_publish_fn Event failed %d\n",
            __func__, __LINE__, rc);
        rc = RETURN_ERR;
        goto cleanup;
    }

cleanup:
    // Cleanup allocated memory
    if (data != NULL) {
        for (int j = 0; j < req_radio_count; j++) {
            // num_vaps differs per radio; unused entries are NULL
            for (int i = 0; i < MAX_NUM_VAP_PER_RADIO; i++) {
                vap_report = &data->u.decoded.em_ap_metrics_report.radio_reports[j].vap_reports[i];
                if (vap_report->sta_link_metrics != NULL) {
                    free(vap_report->sta_link_metrics);
                }
                if (vap_report->sta_traffic_stats != NULL) {
                    free(vap_report->sta_traffic_stats);
                }
            }
        }
        // u.encoded.raw is NULL if encode was not reached (data is memset)
        free(data->u.encoded.raw);
        free(data);
    }

    return rc;
}

int em_ap_report_config_task(wifi_app_t *app, em_config_t *em_config,
    wifi_mon_stats_request_state_t state, int radio_index, em_policy_req_type_t policy_type)
{
    int rc = RETURN_OK;
    int interval = em_config->ap_metric_policy.interval;
    em_ap_report_callback_arg_t *task_args = &em_ap_metrics_report_cache.args;

    if (state == mon_stats_request_state_stop) {
        rc = scheduler_cancel_timer_task(app->ctrl->sched,
            em_ap_metrics_report_cache.args.sched_id);
        if (rc != 0) {
            wifi_util_error_print(WIFI_EM,
                "%s:%d: Schedular task removal failure for sched id %d\n", __func__, __LINE__,
                em_ap_metrics_report_cache.args.sched_id);
            return RETURN_ERR;
        }
        wifi_util_dbg_print(WIFI_EM, "%s:%d: Schedular task removal success for sched_id:%d\n",
            __func__, __LINE__, em_ap_metrics_report_cache.args.sched_id);
        em_ap_metrics_report_cache.args.sched_id = 0;

        return RETURN_OK;
    }

    task_args->app = app;
    task_args->policy_type = policy_type;
    task_args->policy_config = *em_config;

    rc = scheduler_add_timer_task(app->ctrl->sched, FALSE,
        &(em_ap_metrics_report_cache.args.sched_id), (void *)ap_report_push_cb, task_args,
        interval * 1000, 0, FALSE);
    if (rc != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d: failed to add timer task\n", __func__, __LINE__);
    }

    wifi_util_dbg_print(WIFI_EM, "%s:%d: added timer task %d with interval=%d for radio index %d\n",
        __func__, __LINE__, em_ap_metrics_report_cache.args.sched_id, interval, radio_index);

    return RETURN_OK;
}

int ap_metrics_collector_config(wifi_app_t *app, wifi_monitor_data_t *data,
    wifi_mon_stats_request_state_t state, em_config_t *em_config, em_policy_req_type_t policy_type)
{
    wifi_event_route_t route;
    int radio_index = -1;
    int radio_count = -1;
    int i = 0;
    unsigned int vapArrayIndex = 0;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();

    if (wifi_mgr == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: wifi_mgr is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    em_route(&route);

    if (em_common_config_to_monitor_queue(data, em_config) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d em Config creation failed %d\r\n", __func__, __LINE__,
            stats_type_client);
        return RETURN_ERR;
    }

    // 1. configure collection task and push to monitor Q
    // 2. Start schedular to collect reports from cache and publish to agent every interval
    // requested by Agent
    radio_count = em_config->radio_metrics_policies.radio_count;

    for (i = 0; i < radio_count; i++) {
        radio_index = em_get_radio_index_from_mac(
            em_config->radio_metrics_policies.radio_metrics_policy[i].ruid);

        if (radio_index == RETURN_ERR) {
            return RETURN_ERR;
        }

        data[i].u.mon_stats_config.data_type = mon_stats_type_radio_channel_stats;
        data[i].u.mon_stats_config.args.radio_index = radio_index;
        data[i].u.mon_stats_config.args.app_info = em_app_event_type_ap_metrics_rad_chan_stats;
        data[i].u.mon_stats_config.args.scan_mode = WIFI_RADIO_SCAN_MODE_NONE;
        data[i].u.mon_stats_config.interval_ms = em_config->ap_metric_policy.interval * 1000;
        data->u.mon_stats_config.start_immediately = true;
        push_event_to_monitor_queue(data + i, wifi_event_monitor_data_collection_config, &route);

        data[i].u.mon_stats_config.data_type = mon_stats_type_vap_stats;
        data[i].u.mon_stats_config.args.radio_index = radio_index;
        data[i].u.mon_stats_config.args.app_info = em_app_event_type_vap_stats_periodic;
        data[i].u.mon_stats_config.interval_ms = em_config->ap_metric_policy.interval * 1000;
        data->u.mon_stats_config.start_immediately = true;
        // for each vap push the event to monitor queue
        // for extended metrics
        for (vapArrayIndex = 0; vapArrayIndex < getNumberVAPsPerRadio(radio_index);
             vapArrayIndex++) {
            data[i].u.mon_stats_config.args.vap_index =
                wifi_mgr->radio_config[data[i].u.mon_stats_config.args.radio_index]
                    .vaps.rdk_vap_array[vapArrayIndex]
                    .vap_index;
            push_event_to_monitor_queue(data + i, wifi_event_monitor_data_collection_config,
                &route);
            wifi_util_dbg_print(WIFI_EM,
                "%s:%d:configuring mon_stats_type_vap_stats radio=%d vap=%d app_info=%d\n",
                __func__, __LINE__, data[i].u.mon_stats_config.args.radio_index,
                data[i].u.mon_stats_config.args.vap_index,
                data[i].u.mon_stats_config.args.app_info);
        }

        if (em_config->ap_metric_policy.interval == 0 ||
            em_ap_metrics_report_cache.args.sched_id == 0) {
            em_ap_report_config_task(app, em_config, state, radio_index, policy_type);
        } else if (em_config->ap_metric_policy.interval !=
                em_ap_metrics_report_cache.args.current_interval &&
            em_ap_metrics_report_cache.args.sched_id > 0) {
            if (scheduler_update_timer_task_interval(app->ctrl->sched,
                    em_ap_metrics_report_cache.args.sched_id,
                    em_config->ap_metric_policy.interval * 1000) != 0) {

                wifi_util_error_print(WIFI_EM,
                    "%s:%d scheduler update timer interval failed for timer task %d of radio "
                    "%d\r\n",
                    __func__, __LINE__, em_ap_metrics_report_cache.args.sched_id, radio_index);
            } else {
                wifi_util_error_print(WIFI_EM,
                    "%s:%d scheduler update timer interval success for timer task:%d with "
                    "interval=%d for radio %d\n",
                    __func__, __LINE__, em_ap_metrics_report_cache.args.sched_id,
                    em_config->ap_metric_policy.interval, radio_index);
            }
        }

        wifi_util_error_print(WIFI_EM,
            "%s:%d scheduler update timer interval else for timer task:%d with interval=%d for "
            "radio %d\n",
            __func__, __LINE__, em_ap_metrics_report_cache.args.sched_id,
            em_config->ap_metric_policy.interval, radio_index);

        em_ap_metrics_report_cache.args.policy_type = policy_type;
        em_ap_metrics_report_cache.args.current_interval = em_config->ap_metric_policy.interval;
    }

    return RETURN_OK;
}

int ap_metrics_config_to_monitor_queue(wifi_app_t *app, wifi_monitor_data_t *data,
    wifi_mon_stats_request_state_t state, em_config_t *em_config)
{
    radio_metrics_policy_t *metrics_pol = NULL;
    em_policy_req_type_t ap_metrics_inclusion = em_ap_metrics_none;
    int rad_cnt = em_config->radio_metrics_policies.radio_count;
    int i = 0;

    if (em_config->ap_metric_policy.interval > 0) {
        for (i = 0; i < rad_cnt; i++) {
            metrics_pol = &em_config->radio_metrics_policies.radio_metrics_policy[i];
            // check further if other optional fields to be included
            if (metrics_pol->traffic_stats == true) {
                if (metrics_pol->link_metrics == true) {
                    ap_metrics_inclusion = em_ap_metrics_link_and_traffic;
                } else {
                    ap_metrics_inclusion = em_ap_metrics_traffic;
                }
            } else if (metrics_pol->link_metrics == true) {
                if (metrics_pol->traffic_stats == true) {
                    ap_metrics_inclusion = em_ap_metrics_link_and_traffic;
                } else {
                    ap_metrics_inclusion = em_ap_metrics_link;
                }
            } else {
                ap_metrics_inclusion = em_ap_metrics_only;
            }
        }
    }

    ap_metrics_collector_config(app, data, state, em_config, ap_metrics_inclusion);

    switch (ap_metrics_inclusion) {
    case em_ap_metrics_only:
        /* Client samples are also needed for the Affiliated AP Metrics counters, so the
         * inclusion flags only select the per-STA TLVs and not whether we sample. */
    case em_ap_metrics_link:
    case em_ap_metrics_traffic:
    case em_ap_metrics_link_and_traffic:
        em_client_diag_config_to_monitor_queue(app, data,
            em_app_event_type_assoc_dev_stats_periodic);

        wifi_util_dbg_print(WIFI_EM, "%s:%d collect link/trafic/both as part of AP Metrics\r\n",
            __func__, __LINE__);
        break;

    case em_ap_metrics_none:
        /* Reporting is disabled: stop the client sampler started for the other policies */
        if (state == mon_stats_request_state_stop) {
            em_client_diag_config_to_monitor_queue(app, data,
                em_app_event_type_assoc_dev_stats_periodic);
        }
        break;

    default:
        break;
    }

    return RETURN_OK;
}

int push_em_config_event_to_monitor_queue(wifi_app_t *app, wifi_mon_stats_request_state_t state,
    em_policy_req_type_t policy, em_config_t *em_config)
{
    wifi_monitor_data_t *data = NULL;
    int ret = RETURN_ERR;
    int radio_count = em_config->radio_metrics_policies.radio_count;
    int i = 0;

    wifi_util_dbg_print(WIFI_EM, "%s:%d radio_count %d\r\n", __func__, __LINE__, radio_count);

    data = (wifi_monitor_data_t *)malloc(radio_count * sizeof(wifi_monitor_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d data allocation failed\r\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    memset(data, 0, radio_count * sizeof(wifi_monitor_data_t));

    for (i = 0; i < radio_count; i++) {
        data[i].u.mon_stats_config.req_state = state;
    }

    switch (policy) {
    case em_policy_req_type_link_metrics:
        wifi_util_dbg_print(WIFI_EM, "%s:%d em_policy_req_type_link_metrics\n", __func__, __LINE__);
        ret = em_client_diag_config_to_monitor_queue(app, data,
            em_app_event_type_assoc_stats_rcpi_monitor);
        break;

    case em_policy_req_type_ap_metrics:
        wifi_util_dbg_print(WIFI_EM, "%s:%d em_policy_req_type_ap_metrics\n", __func__, __LINE__);
        ret = ap_metrics_config_to_monitor_queue(app, data, state, em_config);
        break;

    default:
        break;
    }

    if (ret == RETURN_ERR) {
        wifi_util_error_print(WIFI_EM, "%s:%d Event trigger failed for %d\r\n", __func__, __LINE__,
            stats_type_client);
        free(data);
        return RETURN_ERR;
    }

    free(data);

    return RETURN_OK;
}

static void ap_report_cache_init()
{
    unsigned int num_of_radios = getNumberRadios();
    wifi_vap_info_map_t *vap_map;
    wifi_vap_info_t *vap_info = NULL;
    ap_metrics_data_t *ap_data = NULL;

    for (int i = 0; i < MAX_NUM_RADIOS; i++) {
        for (int j = 0; j < MAX_NUM_VAP_PER_RADIO; j++) {
            em_ap_metrics_report_cache.radio_report[i].ap_data[j].client_stats_map =
                hash_map_create();
            wifi_util_dbg_print(WIFI_EM, "%s:%d: Hash maps created\n", __func__, __LINE__);
        }
    }

    for (unsigned int i = 0; i < num_of_radios; i++) {
        vap_map = (wifi_vap_info_map_t *)get_wifidb_vap_map(i);
        if (!vap_map) {
            continue;
        }

        for (unsigned int j = 0; j < vap_map->num_vaps; j++) {
            vap_info = &vap_map->vap_array[j];
            if (vap_info == NULL) {
                wifi_util_dbg_print(WIFI_EM, "%s:%d NULL VAP\r\n", __func__, __LINE__);
                continue;
            }

            ap_data = &em_ap_metrics_report_cache.radio_report[i].ap_data[j];
            ap_data->vap_index = vap_info->vap_index;

            wifi_util_dbg_print(WIFI_EM,
                "%s:%d FIRST Time update of AP METRICS REPORT cache array Updated for vap "
                "index:%d\n",
                __func__, __LINE__, vap_info->vap_index);
        }
    }
}

int handle_em_webconfig_event(wifi_app_t *app, wifi_event_t *event)
{
    em_config_t *current_policy_cfg = &app->data.u.em_data.em_config;
    int temp_count = 0;
    webconfig_subdoc_data_t *webconfig_data = NULL;
    em_config_t *new_policy_cfg = NULL;
    int rad_cnt = -1;
    bool interval_changed = false;
    bool metrics_different = false;

    if (event == NULL) {
        wifi_util_dbg_print(WIFI_EM, "%s %d input arguements are NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_data = event->u.webconfig_data;
    if (webconfig_data == NULL) {
        wifi_util_dbg_print(WIFI_EM, "%s %d webconfig_data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (webconfig_data->type != webconfig_subdoc_type_em_config) {
        return RETURN_ERR;
    }

    new_policy_cfg = &webconfig_data->u.decoded.em_config;
    rad_cnt = new_policy_cfg->radio_metrics_policies.radio_count;

    /*  AP metrics:
        1. if currently policy interval is active, stop the time and reset timer. If not start
       afresh if > 0
        2. if interval is same, skip interval check, check other policy changes,
        3. if policy interval = 0 just stop
        4. Also RCPI/Threshhold for AP metrics - TBD
        5. channel util > 0, if recent collection has crossed limit - TBD*/

    // check for em_app_policy_req_type_ap_metrics
    // only update ap metrics related data to app data's config
    for (int i = 0; i < rad_cnt; i++) {
        interval_changed = false;
        metrics_different = false;
        if (new_policy_cfg->ap_metric_policy.interval !=
            current_policy_cfg->ap_metric_policy.interval) {
            interval_changed = true;
        }

        if (memcmp(&new_policy_cfg->radio_metrics_policies,
                &current_policy_cfg->radio_metrics_policies,
                sizeof(radio_metrics_policies_t)) != 0) {
            metrics_different = true;
        }

        if (new_policy_cfg->ap_metric_policy.interval >= 0 ||
            (interval_changed && metrics_different)) {
            wifi_util_dbg_print(WIFI_EM, "%s:%d New radio ap policy rcvd \n", __func__, __LINE__);
            temp_count = new_policy_cfg->radio_metrics_policies.radio_count;
            current_policy_cfg->radio_metrics_policies.radio_count = temp_count;
            if (temp_count != 0) {
                memcpy(current_policy_cfg->radio_metrics_policies.radio_metrics_policy,
                    new_policy_cfg->radio_metrics_policies.radio_metrics_policy,
                    temp_count * sizeof(radio_metrics_policy_t));

                current_policy_cfg->ap_metric_policy.interval =
                    new_policy_cfg->ap_metric_policy.interval;

                wifi_util_dbg_print(WIFI_EM, "%s:%d New radio ap policy updated \n", __func__,
                    __LINE__);
            }
        }
        if (current_policy_cfg->ap_metric_policy.interval == 0) {
            push_em_config_event_to_monitor_queue(app, mon_stats_request_state_stop,
                em_policy_req_type_ap_metrics, new_policy_cfg);
        } else {
            push_em_config_event_to_monitor_queue(app, mon_stats_request_state_start,
                em_policy_req_type_ap_metrics, new_policy_cfg);
        }
    }

    /*  1. STA Rcpi/threshold ==> send only link metrics
        2. sta link metrics = 1, then send as part of ap metrics, not covered here */
    // em_app_policy_req_type_link_metrics
    for (int i = 0; i < rad_cnt; i++) {
        if (new_policy_cfg->radio_metrics_policies.radio_metrics_policy[i].sta_rcpi_threshold > 0) {
            temp_count = new_policy_cfg->radio_metrics_policies.radio_count;
            current_policy_cfg->radio_metrics_policies.radio_count = temp_count;
            if (temp_count != 0) {
                // To be tested, commenting as this overrides the curre
                memcpy(current_policy_cfg->radio_metrics_policies.radio_metrics_policy,
                    new_policy_cfg->radio_metrics_policies.radio_metrics_policy,
                    temp_count * sizeof(radio_metrics_policy_t));
            }

            push_em_config_event_to_monitor_queue(app, mon_stats_request_state_start,
                em_policy_req_type_link_metrics, current_policy_cfg);
        } else {
            // stop monitoring if 0
            push_em_config_event_to_monitor_queue(app, mon_stats_request_state_stop,
                em_policy_req_type_link_metrics, current_policy_cfg);
        }
    }
#if 0
    current_policy_cfg->em_config.ap_metric_policy = new_policy_cfg->ap_metric_policy;
    current_policy_cfg->em_config.backhaul_bss_config_policy =
        new_policy_cfg->backhaul_bss_config_policy;

    temp_count = new_policy_cfg->btm_steering_dslw_policy.sta_count;
    current_policy_cfg->em_config.btm_steering_dslw_policy.sta_count = temp_count;

    if (temp_count != 0) {
        memcpy(current_policy_cfg->em_config.btm_steering_dslw_policy.disallowed_sta,
            new_policy_cfg->btm_steering_dslw_policy.disallowed_sta,
            temp_count * sizeof(mac_addr_t));
    }

    current_policy_cfg->em_config.channel_scan_reporting_policy =
        new_policy_cfg->channel_scan_reporting_policy;

    temp_count = new_policy_cfg->local_steering_dslw_policy.sta_count;
    current_policy_cfg->em_config.local_steering_dslw_policy.sta_count = temp_count;
    if (temp_count != 0) {
        memcpy(current_policy_cfg->em_config.local_steering_dslw_policy.disallowed_sta,
            new_policy_cfg->local_steering_dslw_policy.disallowed_sta,
            temp_count * sizeof(mac_addr_t));
    }

    temp_count = new_policy_cfg->radio_metrics_policies.radio_count;
    current_policy_cfg->em_config.radio_metrics_policies.radio_count = temp_count;
    if (temp_count != 0) {
        memcpy(current_policy_cfg->em_config.radio_metrics_policies.radio_metrics_policy,
            new_policy_cfg->radio_metrics_policies.radio_metrics_policy,
            temp_count * sizeof(radio_metrics_policy_t));
    }

    push_em_config_event_to_monitor_queue(app, mon_stats_request_state_start);
#endif
    return RETURN_OK;
}

static int em_process_scan_init_command(unsigned int radio_index, channel_scan_request_t *scan_req)
{
    wifi_monitor_data_t *data;
    int valid_chan_count = 0;
    wifi_radio_operationParam_t *radioOperation = NULL;

    wifi_util_dbg_print(WIFI_EM, "%s:%d radio_index: %d \n", __func__, __LINE__, radio_index);

    data = (wifi_monitor_data_t *)malloc(sizeof(wifi_monitor_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d data allocation failed\r\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    memset(data, 0, sizeof(wifi_monitor_data_t));
    /*
     * The operating class received from the Controller is not validated
     * against the current operating class of the radio, since they may
     * legitimately differ and validating them could unintentionally
     * trigger a FULL scan.
     *
     * Channels provided in the request are directly collected for the
     * scan. If no channels are present in the request.
     * the scan falls back to FULL scan mode.
     */
    for (unsigned int i = 0; i < scan_req->num_operating_classes; i++) {
        for (unsigned int j = 0; j < scan_req->operating_classes[i].num_channels; j++) {
            if (valid_chan_count >= MAX_CHANNELS) {
                wifi_util_dbg_print(WIFI_EM,
                    "%s:%d channel list full (%d). Ignoring extra channels from controller\n",
                    __func__, __LINE__, MAX_CHANNELS);
                break;
            }
            data->u.mon_stats_config.args.channel_list.channels_list[valid_chan_count] =
                scan_req->operating_classes[i].channels[j];
            wifi_util_dbg_print(WIFI_EM, "%s:%d channel number:%u\n", __func__, __LINE__,
                scan_req->operating_classes[i].channels[j]);
            valid_chan_count++;
        }
    }

    data->u.mon_stats_config.args.radio_index = radio_index;
    // dummy value since it will be cancelled after first result
    data->u.mon_stats_config.interval_ms = EM_NEIGBOUR_SCAN_INTERVAL_MSEC;
    data->u.mon_stats_config.args.channel_list.num_channels = valid_chan_count;
    if (valid_chan_count > 0)
        data->u.mon_stats_config.args.scan_mode =
            WIFI_RADIO_SCAN_MODE_SELECT_CHANNELS; // Scan only requested channels.
    else
        data->u.mon_stats_config.args.scan_mode =
            WIFI_RADIO_SCAN_MODE_FULL; // Perform Full Scan since no channels in request.
    data->u.mon_stats_config.inst = wifi_app_inst_easymesh;

    radioOperation = getRadioOperationParam(radio_index);
    if (data->u.mon_stats_config.args.scan_mode == WIFI_RADIO_SCAN_MODE_FULL &&
        radioOperation->band == WIFI_FREQUENCY_6_BAND) {
        data->u.mon_stats_config.args.dwell_time = 110;
    } else {
        data->u.mon_stats_config.args.dwell_time = 20;
    }

    data->u.mon_stats_config.req_state = mon_stats_request_state_start;
    data->u.mon_stats_config.start_immediately = true;
    data->u.mon_stats_config.delay_provider_sec = EM_NEIGBOUR_SCAN_PROVIDER_DELAY_SEC;

    config_em_neighbour_scan(data, radio_index);
    // config_em_chan_util(data, radio_index);

    if (NULL != data) {
        free(data);
        data = NULL;
    }
    return RETURN_OK;
}

static void em_config_channel_scan(void *data, unsigned int len)
{
    mac_address_t radio_mac;
    mac_addr_str_t mac_str;
    radio_interface_mapping_t *radio_iface_map = NULL;
    channel_scan_request_t *scan_req;
    wifi_mgr_t *mgr;
    wifi_platform_property_t *wifi_prop;

    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NUll data Pointer\n", __func__, __LINE__);
        return;
    }

    if (len < sizeof(channel_scan_request_t)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid parameter size \r\n", __func__, __LINE__);
        return;
    }

    mgr = get_wifimgr_obj();
    if (mgr == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d Mgr object is NULL \r\n", __func__, __LINE__);
        return;
    }

    wifi_prop = &mgr->hal_cap.wifi_prop;
    scan_req = (channel_scan_request_t *)data;

    for (unsigned int k = 0;
         k < (sizeof(wifi_prop->radio_interface_map) / sizeof(radio_interface_mapping_t)); k++) {
        radio_iface_map = &(wifi_prop->radio_interface_map[k]);
        if (radio_iface_map == NULL) {
            printf("%s:%d: Unable to find the radio interface map entry \n", __func__, __LINE__);
            return;
        }
        mac_address_from_name(radio_iface_map->interface_name, radio_mac);
        if (memcmp(scan_req->ruid, radio_mac, sizeof(mac_addr_t)) == 0) {
            wifi_util_dbg_print(WIFI_EM, "%s:%d Processing channel scan for Radio : %s\n", __func__,
                __LINE__, to_mac_str(radio_mac, mac_str));
            em_process_scan_init_command(wifi_prop->radio_interface_map[k].radio_index, scan_req);
            break;
        }
    }
}

static int em_start_btm_neighbor_scan(frame_data_t *mgmt)
{
    unsigned int radio_index;
    channel_scan_request_t scan_req;
    wifi_vap_info_t *vap_info = NULL;

    memset(&scan_req, 0, sizeof(scan_req));

    vap_info = getVapInfo(mgmt->frame.ap_index);
    if (vap_info == NULL) {
        wifi_util_dbg_print(WIFI_EM,
            "%s:%d Failed to get VAP info for ap_index %d; clearing pending BTM state\n", __func__,
            __LINE__, mgmt->frame.ap_index);
        g_btm_pending_valid = false;
        memset(&g_pending_btm, 0, sizeof(g_pending_btm));
        return RETURN_ERR;
    }
    radio_index = vap_info->radio_index;

    // num_operating_classes = 0 → FULL scan
    scan_req.num_operating_classes = 0;

    return em_process_scan_init_command(radio_index, &scan_req);
}

static void em_parse_btm_query_neighbor_ies(uint8_t *ies, uint32_t ies_len,
    em_btm_req_ctrl_msg_t *btm)
{
    while (ies_len >= 2 && btm->num_neighbors < EM_MAX_NEIGHBORS) {
        uint8_t ie_id = ies[0];
        uint32_t ie_len = ies[1];

        if (2 + ie_len > ies_len) {
            break;
        }

        if (ie_id == IEEE80211_EID_NEIGHBOR && ie_len >= IEEE80211_NEIGHBOR_REPORT_MIN_LEN) {
            uint8_t *ie_data = &ies[2];

            neighbor_with_opclass_t n_local;
            neighbor_with_opclass_t *n_ext = &n_local;
            wifi_neighbor_ap2_t *n = &n_ext->base;

            memset(&n_local, 0, sizeof(n_local));

            to_mac_str(ie_data, n->ap_BSSID);
            n_ext->opClass = ie_data[10];
            n->ap_Channel = ie_data[11];

            // SSID is optional in Neighbor IE, leave empty
            n->ap_SSID[0] = '\0';

            btm->neighbors[btm->num_neighbors] = n_local;
            btm->num_neighbors++;
        }

        ies += 2 + ie_len;
        ies_len -= 2 + ie_len;
    }

    btm->neighbor_list_present = (btm->num_neighbors > 0);
}

static int em_handle_btm_query_frame(wifi_app_t *app, void *data)
{
    uint8_t *frame;
    uint8_t *ies;
    uint32_t len, ies_len;
    uint8_t category, action;
    uint8_t dialog_token, query_reason;
    bool neighbor_list_present = false;

    frame_data_t *mgmt = (frame_data_t *)data;
    if (!mgmt || mgmt->frame.len < IEEE80211_HDRLEN_EM + 4) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d Invalid mgmt frame: mgmt=%p len=%zu, required_min=%d\n", __func__, __LINE__,
            mgmt, mgmt ? mgmt->frame.len : 0, IEEE80211_HDRLEN_EM + 4);
        return RETURN_ERR;
    }

    frame = mgmt->data;
    len = mgmt->frame.len;

    // BTM Query fixed fields:
    // [Category]      (1)
    // [Action = 6]    (1)
    // [Dialog Token] (1)
    // [Query Reason] (1)

    // Parse fixed BTM Query fields
    category = frame[IEEE80211_HDRLEN_EM];
    action = frame[IEEE80211_HDRLEN_EM + 1];
    dialog_token = frame[IEEE80211_HDRLEN_EM + 2];
    query_reason = frame[IEEE80211_HDRLEN_EM + 3];

    if (category != WNM_CATEGORY || action != WNM_EM_WNM_BTM_QUERY) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d unsupported Category or action received for BTM query,"
            "category: %d, action: %d\n",
            __func__, __LINE__, category, action);
        return RETURN_ERR;
    }

    // Parse optional IEs
    ies = &frame[IEEE80211_HDRLEN_EM + 4];
    ies_len = len - (IEEE80211_HDRLEN_EM + 4);

    uint8_t *ies_start = ies;
    uint32_t ies_start_len = ies_len;

    while (ies_len >= 2) {
        uint8_t ie_id = ies[0];
        uint32_t ie_len = ies[1];

        if (2 + ie_len > ies_len) {
            break;
        }

        if (ie_id == IEEE80211_EID_NEIGHBOR) {
            neighbor_list_present = true;
            break;
        }

        ies += 2 + ie_len;
        ies_len -= 2 + ie_len;
    }

    em_btm_req_ctrl_msg_t btm_req;
    memset(&btm_req, 0, sizeof(btm_req));
    btm_req.ap_index = mgmt->frame.ap_index;
    memcpy(btm_req.sta_mac, mgmt->frame.sta_mac, sizeof(mac_address_t));
    btm_req.dialog_token = dialog_token;
    btm_req.query_reason = query_reason;
    btm_req.request_mode = 0;

    // Neighbor list present in BTM Query
    if (neighbor_list_present) {
        em_parse_btm_query_neighbor_ies(ies_start, ies_start_len, &btm_req);
        if (btm_req.num_neighbors > 0) {
            btm_req.request_mode = 0x01;
        }

        push_event_to_ctrl_queue(&btm_req, sizeof(em_btm_req_ctrl_msg_t), wifi_event_type_command,
            wifi_event_type_send_btm_req, NULL);

        wifi_util_info_print(WIFI_EM,
            "%s:%d BTM Query with STA suggested neighbor list (%u neighbors)\n", __func__, __LINE__,
            btm_req.num_neighbors);

        return RETURN_OK;
    }

    // No neighbor list in query, trigger scan. Reject concurrent scan-based requests so the single
    // global pending state is not overwritten.
    if (g_btm_pending_valid) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d BTM Query already pending; rejecting concurrent request\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    // Save pending request globally for scan completion
    memset(&g_pending_btm, 0, sizeof(g_pending_btm));
    memcpy(&g_pending_btm, &btm_req, sizeof(g_pending_btm));
    g_btm_pending_valid = true;

    if (em_start_btm_neighbor_scan(mgmt) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d Failed to start neighbor scan\n", __func__, __LINE__);
        g_btm_pending_valid = false;
        memset(&g_pending_btm, 0, sizeof(g_pending_btm));
        return RETURN_ERR;
    }

    return RETURN_OK;
}

static int em_handle_wnm_action_frame(wifi_app_t *app, void *data)
{
    uint8_t *frame;
    uint8_t category, action;

    frame_data_t *mgmt = (frame_data_t *)data;

    if (!mgmt || mgmt->frame.len < IEEE80211_HDRLEN_EM + 2) {
        return RETURN_ERR;
    }

    frame = mgmt->data;

    // Minimum length: 24 (802.11 hdr) + 1 (category) + 1 (action) + 1 (dialog token) + 1 (query
    // reason)
    category = frame[IEEE80211_HDRLEN_EM];
    action = frame[IEEE80211_HDRLEN_EM + 1];

    // Return if category is not WNM
    if (category != WNM_CATEGORY) {
        return RETURN_OK;
    }

    switch (action) {
    case WNM_EM_WNM_BTM_QUERY:
        return em_handle_btm_query_frame(app, data);

    default:
        wifi_util_dbg_print(WIFI_EM, "%s:%d Unsupported WNM action=%u\n", __func__, __LINE__,
            action);
        break;
    }

    return RETURN_OK;
}

static int em_toggle_disconn_steady_state(void *data, unsigned int len)
{

    vap_svc_t *ext_svc = NULL;
    vap_svc_ext_t *ext = NULL;
    bool do_set;

    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NUll data Pointer\n", __func__, __LINE__);
        return bus_error_general;
    }
    if (len < sizeof(bool)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid parameter size \r\n", __func__, __LINE__);
        return bus_error_general;
    }

    do_set = *(bool *)data;
    if (do_set) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d: Setting disconnected steady state\n", __func__,
            __LINE__);
    } else {
        wifi_util_dbg_print(WIFI_EM,
            "%s:%d: Unsetting disconnected steady state -> "
            "Setting disconnected scan list none state \n",
            __func__, __LINE__);
    }

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    ext = &ext_svc->u.ext;

    if (do_set) {
        if (ext->conn_state == connection_state_connected ||
            ext->conn_state == connection_state_connected_scan_list ||
            ext->conn_state == connection_state_connected_wait_for_csa ||
            ext->conn_state == connection_state_connection_in_progress ||
            ext->conn_state == connection_state_connection_to_lcb_in_progress ||
            ext->conn_state == connection_state_connection_to_nb_in_progress) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d cannot transition from `connection_state_*` state "
                "(%d) to `connection_state_disconnected_steady`\r\n",
                __FUNCTION__, __LINE__, ext->conn_state);
            return bus_error_general;
        }

        ext->conn_state = connection_state_disconnected_steady;
    } else {
        if (ext->conn_state != connection_state_disconnected_steady) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d cannot selectively transition from any state "
                "besides `connection_state_disconnected_steady` to "
                "`connection_state_disconnected_scan_list_none`\r\n",
                __FUNCTION__, __LINE__);
            return bus_error_general;
        }
        ext->conn_state = connection_state_disconnected_scan_list_none;

        // Timeout to reset the SVC
        ext_svc->event_fn(ext_svc, wifi_event_type_exec, wifi_event_exec_timeout,
            vap_svc_event_none, NULL);
    }

    return bus_error_success;
}

static wifi_vap_info_t *get_mesh_sta_vap_by_mac(wifi_mgr_t *mgr, unsigned char *mac)
{
    unsigned int r, i, num_vaps;

    for (r = 0; r < getNumberRadios() && r < MAX_NUM_RADIOS; r++) {
        num_vaps = mgr->radio_config[r].vaps.vap_map.num_vaps;
        if (num_vaps > MAX_NUM_VAP_PER_RADIO) {
            num_vaps = MAX_NUM_VAP_PER_RADIO;
        }
        for (i = 0; i < num_vaps; i++) {
            wifi_vap_info_t *v = &mgr->radio_config[r].vaps.vap_map.vap_array[i];
            if (vap_svc_is_mesh_ext(v->vap_index) && v->vap_mode == wifi_vap_mode_sta &&
                memcmp(v->u.sta_info.mac, mac, sizeof(mac_addr_t)) == 0) {
                return v;
            }
        }
    }
    return NULL;
}

// Global operating classes of Table E-4: 81-84 are 2.4 GHz, 115-130 are 5 GHz, 131-137 are 6 GHz.
static bool em_op_class_is_in_band(unsigned char op_class, wifi_freq_bands_t band)
{
    if (op_class >= 81 && op_class <= 84) {
        return band == WIFI_FREQUENCY_2_4_BAND;
    }
    if (op_class >= 115 && op_class <= 130) {
        return band == WIFI_FREQUENCY_5_BAND || band == WIFI_FREQUENCY_5L_BAND || band == WIFI_FREQUENCY_5H_BAND;
    }
    if (op_class >= 131 && op_class <= 137) {
        return band == WIFI_FREQUENCY_6_BAND;
    }
    return false;
}

// Reports the result of a backhaul steering request that is answered here, as the connection status of the target
// BSSID.
static void em_report_backhaul_steer_result(unsigned int vap_index, bssid_t target_bssid,
    wifi_connection_status_t status)
{
    rdk_sta_data_t sta_data;

    memset(&sta_data, 0, sizeof(rdk_sta_data_t));
    sta_data.stats.vap_index = vap_index;
    sta_data.stats.connect_status = status;
    memcpy(sta_data.bss_info.bssid, target_bssid, sizeof(bssid_t));
    em_handle_sta_conn_status(NULL, &sta_data);
}

static void em_handle_backhaul_steer(void *data, unsigned int len)
{
    bh_steering_req_t *req;
    wifi_mgr_t *mgr;
    wifi_ctrl_t *ctrl;
    vap_svc_t *ext_svc;
    wifi_vap_info_t *sta_vap;
    wifi_vap_info_t steer_vap;
    wifi_freq_bands_t band;
    mac_addr_str_t sta_str, bssid_str;

    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NULL data pointer\n", __func__, __LINE__);
        return;
    }

    if (len != sizeof(bh_steering_req_t)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid length %u, expected %zu\n", __func__, __LINE__, len,
            sizeof(bh_steering_req_t));
        return;
    }

    req = (bh_steering_req_t *)data;
    to_mac_str(req->bh_sta_mac_addr, sta_str);
    to_mac_str(req->target_bssid, bssid_str);
    wifi_util_info_print(WIFI_EM, "%s:%d BH Steer Request received: sta=%s target_bssid=%s op_class=%d channel=%d\n",
        __func__, __LINE__, sta_str, bssid_str, req->op_class, req->channel_num);

    mgr = (wifi_mgr_t *)get_wifimgr_obj();
    if (mgr == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d wifi mgr object is NULL\n", __func__, __LINE__);
        em_report_backhaul_steer_result(0, req->target_bssid, wifi_connection_status_ap_not_found);
        return;
    }

    sta_vap = get_mesh_sta_vap_by_mac(mgr, req->bh_sta_mac_addr);
    if (sta_vap == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d No mesh STA vap found for sta=%s\n", __func__, __LINE__, sta_str);
        em_report_backhaul_steer_result(0, req->target_bssid, wifi_connection_status_ap_not_found);
        return;
    }

    if (!is_bssid_valid(req->target_bssid) || (!sta_vap->u.sta_info.enabled && !sta_vap->u.sta_info.ignite_enabled)) {
        wifi_util_error_print(WIFI_EM, "%s:%d sta=%s is disabled or target_bssid=%s is not valid\n", __func__, __LINE__,
            sta_str, bssid_str);
        em_report_backhaul_steer_result(sta_vap->vap_index, req->target_bssid, wifi_connection_status_ap_not_found);
        return;
    }

    // Channel 0 stands for the current channel of the radio.
    band = mgr->radio_config[sta_vap->radio_index].oper.band;
    if (req->channel_num != 0 &&
        (!em_op_class_is_in_band(req->op_class, band) ||
            is_wifi_channel_valid(&mgr->hal_cap.wifi_prop, band, req->channel_num) != RETURN_OK)) {
        wifi_util_error_print(WIFI_EM, "%s:%d sta=%s cannot operate on channel %d (op_class=%d)\n", __func__, __LINE__,
            sta_str, req->channel_num, req->op_class);
        em_report_backhaul_steer_result(sta_vap->vap_index, req->target_bssid, wifi_connection_status_disabled);
        return;
    }

    wifi_util_info_print(WIFI_EM, "%s:%d Mesh STA vap_index=%d ssid='%s' -> target_bssid=%s\n", __func__, __LINE__,
        sta_vap->vap_index, sta_vap->u.sta_info.ssid, bssid_str);

    // Trigger the mesh STA connection state machine with the target BSSID.
    steer_vap = *sta_vap;
    memcpy(steer_vap.u.sta_info.bssid, req->target_bssid, sizeof(bssid_t));

    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d wifi ctrl object is NULL\n", __func__, __LINE__);
        em_report_backhaul_steer_result(sta_vap->vap_index, req->target_bssid, wifi_connection_status_ap_not_found);
        return;
    }

    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    if (ext_svc == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d mesh ext service not available\n", __func__, __LINE__);
        em_report_backhaul_steer_result(sta_vap->vap_index, req->target_bssid, wifi_connection_status_ap_not_found);
        return;
    }

    // Nothing to do when the STA is already connected to the target.
    if (ext_svc->u.ext.conn_state == connection_state_connected &&
        ext_svc->u.ext.connected_vap_index == sta_vap->vap_index &&
        memcmp(ext_svc->u.ext.last_connected_bss.external_ap.bssid, req->target_bssid, sizeof(bssid_t)) == 0) {
        wifi_util_info_print(WIFI_EM, "%s:%d sta=%s is already connected to target_bssid=%s\n", __func__, __LINE__,
            sta_str, bssid_str);
        em_report_backhaul_steer_result(sta_vap->vap_index, req->target_bssid, wifi_connection_status_connected);
        return;
    }

    ext_svc->u.ext.new_bss_channel = (req->channel_num != 0) ? req->channel_num :
                                                               mgr->radio_config[sta_vap->radio_index].oper.channel;
    ext_svc->event_fn(ext_svc, wifi_event_type_webconfig, wifi_event_webconfig_set_data_sta_bssid, vap_svc_event_none,
        &steer_vap);
}

bus_error_t em_backhaul_steer(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    char *pTmp = NULL;

    (void)user_data;

    if (!name) {
        wifi_util_error_print(WIFI_EM, "%s:%d Property name is not found\n", __func__, __LINE__);
        return bus_error_element_name_missing;
    }

    if (p_data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NULL p_data\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_bytes) || (pTmp == NULL)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Wrong bus data_type:%x or null data\n", __func__, __LINE__,
            p_data->data_type);
        return bus_error_invalid_input;
    }

    if (p_data->raw_data_len != sizeof(bh_steering_req_t)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Invalid raw_data_len %u, expected %zu\n", __func__, __LINE__,
            p_data->raw_data_len, sizeof(bh_steering_req_t));
        return bus_error_invalid_input;
    }

    wifi_util_info_print(WIFI_EM, "%s:%d Pushing event to ctrl queue (len=%u)\n", __func__, __LINE__,
        p_data->raw_data_len);
    if (push_event_to_ctrl_queue(pTmp, p_data->raw_data_len, wifi_event_type_command, wifi_event_type_backhaul_steer,
            NULL) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d Failed to push the event to ctrl queue\n", __func__, __LINE__);
        return bus_error_general;
    }

    return bus_error_success;
}

void handle_em_command_event(wifi_app_t *app, wifi_event_t *event)
{
    bool monitor_done;

    switch (event->sub_type) {
    case wifi_event_type_notify_monitor_done:
        pthread_mutex_lock(&monitor_done_lock);
        is_monitor_done = true;
        pthread_mutex_unlock(&monitor_done_lock);
        break;

    case wifi_event_type_start_channel_scan:
        pthread_mutex_lock(&monitor_done_lock);
        monitor_done = is_monitor_done;
        pthread_mutex_unlock(&monitor_done_lock);
        if (monitor_done) {
            em_config_channel_scan(event->u.core_data.msg, event->u.core_data.len);
        }
        break;

    case wifi_event_type_sta_client_info:
        handle_sta_client_info(app, event->u.core_data.msg);
        break;

    case wifi_event_type_toggle_disconn_steady_state:
        em_toggle_disconn_steady_state(event->u.core_data.msg, event->u.core_data.len);
        break;

    case wifi_event_type_backhaul_steer:
        em_handle_backhaul_steer(event->u.core_data.msg, event->u.core_data.len);
        break;

    case wifi_event_type_backhaul_steer_result:
        if (event->u.core_data.len == sizeof(rdk_sta_data_t)) {
            em_handle_sta_conn_status(app, event->u.core_data.msg);
        }
        break;

    default:
        break;
    }
}

static int em_beacon_report_publish(bus_handle_t *handle, void *msg_data)
{
    int rc;
    webconfig_subdoc_data_t *wb_data = NULL;
    wifi_ctrl_t *ctrl = NULL;
    raw_data_t p_data;
    wifi_mgr_t *mgr = NULL;
    unsigned int i = 0;

    if (msg_data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s %d NULL pointer \n", __func__, __LINE__);
        return 0;
    }

    wb_data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (wb_data == NULL) {
        wifi_util_error_print(WIFI_EM,
            "%s %d malloc failed to allocate webconfig_subdoc_data_t, size %d\n", __func__,
            sizeof(webconfig_subdoc_data_t));
        return bus_error_general;
    }

    memset(wb_data, 0, sizeof(webconfig_subdoc_data_t));
    memcpy(&(wb_data->u.decoded.sta_beacon_report), msg_data, sizeof(sta_beacon_report_reponse_t));

    mgr = get_wifimgr_obj();
    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    wb_data->u.decoded.hal_cap = mgr->hal_cap;
    for (i = 0; i < getNumberRadios(); i++) {
        wb_data->u.decoded.radios[i] = mgr->radio_config[i];
    }

    if (webconfig_encode(&ctrl->webconfig, wb_data, webconfig_subdoc_type_beacon_report) !=
        webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Webconfig set failed\n", __func__, __LINE__);
        if (wb_data != NULL) {
            free(wb_data);
        }
        return bus_error_general;
    }

    memset(&p_data, 0, sizeof(raw_data_t));

    p_data.data_type = bus_data_type_string;
    p_data.raw_data.bytes = (void *)wb_data->u.encoded.raw;
    p_data.raw_data_len = strlen(wb_data->u.encoded.raw) + 1;

    rc = get_bus_descriptor()->bus_event_publish_fn(handle, WIFI_EM_BEACON_REPORT, &p_data);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_EM, "%s:%d: bus_event_publish_fn Event failed %d\n", __func__,
            __LINE__, rc);
        free(wb_data->u.encoded.raw);
        free(wb_data);
        return RETURN_ERR;
    } else {
        wifi_util_dbg_print(WIFI_EM, "%s:%d: bus_event_publish_fn Event for %s\n", __func__,
            __LINE__, WIFI_EM_BEACON_REPORT);
    }

    free(wb_data->u.encoded.raw);
    free(wb_data);
    return RETURN_OK;
}

static int em_process_beacon_rep(mac_address_t sta_mac, wifi_hal_rrm_report_t *rep, wifi_app_t *app,
    const struct ieee80211_mgmt *mgmt, size_t len, int ap_index)
{
    sta_beacon_report_reponse_t report;
    size_t data_len;
    mac_addr_str_t mac_str;

    memset(&report, 0, sizeof(report));
    memcpy(report.mac_addr, sta_mac, sizeof(mac_address_t));
    report.ap_index = ap_index;
    report.dialog_token = rep->dialog_token;
    report.num_br_data = rep->size;

    size_t min_len = IEEE80211_HDRLEN_EM + 1 + sizeof(mgmt->u.action.u.rrm);
    if (len <= min_len) {
        wifi_util_error_print(WIFI_EM, "%s:%d short beacon report frame len=%zu (min=%zu)\n",
            __func__, __LINE__, len, min_len);
        return -1;
    }

    data_len = len - min_len;
    if (data_len == 0 || data_len > MAX_FRAME_SZ) {
        wifi_util_error_print(WIFI_EM, "%s:%d invalid beacon report data_len=%zu (max=%d)\n",
            __func__, __LINE__, data_len, MAX_FRAME_SZ);
        return -1;
    }
    report.data = (unsigned char *)malloc(data_len);
    if (report.data == NULL) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d failed to allocate %zu bytes for beacon report data\n", __func__, __LINE__,
            data_len);
        return -1;
    }
    report.data_len = data_len;
    memcpy(report.data, mgmt->u.action.u.rrm.variable, data_len);

    to_mac_str(sta_mac, mac_str);
    wifi_util_dbg_print(WIFI_EM,
        "%s:%d forwarding beacon report: sta=%s ap_index=%d num_reports=%zu data_len=%u\n",
        __func__, __LINE__, mac_str, ap_index, rep->size, report.data_len);

    int rc = em_beacon_report_publish(&app->ctrl->handle, &report);
    free(report.data);
    return rc;
}

static int em_handle_action_frame(wifi_app_t *apps, void *arg)
{
    frame_data_t *mgmt_frame = (frame_data_t *)arg;
    wifi_hal_rrm_report_t rep;
    mac_address_t mac_addr;

    if (mgmt_frame == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NULL arg\n", __func__, __LINE__);
        return -1;
    }

    const struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)mgmt_frame->data;
    size_t len = mgmt_frame->frame.len;

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NULL ctrl\n", __func__, __LINE__);
        return -1;
    }

    if (mgmt == NULL || len <= 32) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d Invalid Beacon Report Not processing\n", __func__,
            __LINE__);
        return -1;
    }

    memcpy(mac_addr, mgmt->sa, ETH_ALEN);
    wifi_util_dbg_print(WIFI_EM, "%s:%d: rrm.action:%d, mode:%d and len:%zu\n", __func__, __LINE__,
        mgmt->u.action.u.rrm.action, ctrl->network_mode, len);

    switch (mgmt->u.action.u.rrm.action) {
    case WLAN_RRM_RADIO_MEASUREMENT_REPORT:
        if (ctrl->network_mode == rdk_dev_mode_type_gw ||
            ctrl->network_mode == rdk_dev_mode_type_em_colocated_node ||
            ctrl->network_mode == rdk_dev_mode_type_em_node) {
            if (wifi_hal_parse_rm_beaon_report(mgmt_frame->frame.ap_index, mgmt, len, &rep) ==
                RETURN_OK) {
                em_process_beacon_rep(mac_addr, &rep, apps, mgmt, len, mgmt_frame->frame.ap_index);
            }
        }
        break;
    default:
        wifi_util_dbg_print(WIFI_EM, "%s:%d: unhandled RRM action type %d\n", __func__, __LINE__,
            mgmt->u.action.u.rrm.action);
        break;
    }
    return 0;
}

static int em_handle_connection_status(wifi_app_t *app, void *data)
{
    const em_connection_status_event_t *conn_status = (const em_connection_status_event_t *)data;
    raw_data_t rdata = { 0 };
    bus_error_t rc;
    mac_addr_str_t sta_mac_str, bssid_str;

    if ((app == NULL) || (conn_status == NULL)) {
        return RETURN_ERR;
    }

    rdata.raw_data.bytes = malloc(sizeof(*conn_status));
    if (rdata.raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Could not allocate connection status data\n",
            __func__, __LINE__);
        return RETURN_ERR;
    }

    wifi_util_info_print(WIFI_EM,
        "%s:%d: Connection Status STA=%s BSSID=%s Status=%u Reason Present=%d Reason=%u\n",
        __func__, __LINE__, to_mac_str((unsigned char *)conn_status->sta_mac, sta_mac_str),
        to_mac_str((unsigned char *)conn_status->bssid, bssid_str), conn_status->status_code,
        conn_status->reason_code_present, conn_status->reason_code);

    rdata.data_type = bus_data_type_bytes;
    memcpy(rdata.raw_data.bytes, conn_status, sizeof(*conn_status));
    rdata.raw_data_len = sizeof(*conn_status);
    rc = get_bus_descriptor()->bus_event_publish_fn(&app->ctrl->handle,
        WIFI_EM_REPORT_CONNECTION_STATUS, &rdata);
    free(rdata.raw_data.bytes);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Connection Status publish failed %d\n", __func__,
            __LINE__, rc);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

int handle_em_hal_event(wifi_app_t *app, wifi_event_subtype_t sub_type, void *data)
{
    switch (sub_type) {
    case wifi_event_br_report:
        wifi_util_info_print(WIFI_EM, "%s:%d: wifi_event_br_report.\n", __func__, __LINE__);
        em_handle_action_frame(app, data);
        break;

    case wifi_event_hal_disassoc_device:
        wifi_util_info_print(WIFI_EM, "%s:%d: wifi_event_hal_disassoc_device \n", __func__,
            __LINE__);
        em_handle_disassoc_device(app, data);
        break;

    case wifi_event_hal_pre_assoc_fail:
    case wifi_event_hal_post_assoc_fail:
        wifi_util_dbg_print(WIFI_EM, "%s:%d: failed_connection event sub_type=%d\n", __func__,
            __LINE__, sub_type);
        em_handle_failed_connection(app, data);
        break;

    case wifi_event_hal_sta_conn_status:
        em_handle_sta_conn_status(app, data);
        break;

    case wifi_event_hal_report_connection_status:
        em_handle_connection_status(app, data);
        break;

    case wifi_event_hal_wnm_action_frame:
        em_handle_wnm_action_frame(app, data);
        break;

    default:
        wifi_util_dbg_print(WIFI_EM, "%s:%d app sub_event:%s not handled\r\n", __func__, __LINE__,
            wifi_event_subtype_to_string(sub_type));
        break;
    }
    return RETURN_OK;
}

bus_error_t start_channel_scan(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    unsigned int len = 0;
    char *pTmp = NULL;

    if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_element_name_missing;
    }

    pTmp = (char *)p_data->raw_data.bytes;
    if ((p_data->data_type != bus_data_type_bytes) || (pTmp == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d wrong bus data_type:%x\n", __func__, __LINE__,
            p_data->data_type);
        return bus_error_invalid_input;
    }

    len = p_data->raw_data_len;
    push_event_to_ctrl_queue((char *)pTmp, len, wifi_event_type_command,
        wifi_event_type_start_channel_scan, NULL);

    return bus_error_success;
}

bus_error_t get_monitor_done(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    bool monitor_done;

    (void)event_name;
    (void)user_data;

    if (p_data == NULL) {
        return bus_error_invalid_input;
    }
    p_data->data_type = bus_data_type_boolean;
    pthread_mutex_lock(&monitor_done_lock);
    monitor_done = is_monitor_done;
    pthread_mutex_unlock(&monitor_done_lock);
    p_data->raw_data.b = monitor_done;
    p_data->raw_data_len = sizeof(p_data->raw_data.b);
    return bus_error_success;
}

bus_error_t get_tx_power(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;

    wifi_util_error_print(WIFI_EM, "%s:%d: transmit power GET\n",
            __func__, __LINE__);

    if (event_name == NULL || p_data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: invalid TX power GET arguments\n", __func__,
            __LINE__);
        return bus_error_invalid_input;
    }
    if (strcmp(event_name, WIFI_EM_GET_TX_POWER) != 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d: unsupported TX power property %s\n", __func__,
            __LINE__, event_name);
        return bus_error_invalid_namespace;
    }

    UINT tx_power[MAX_NUM_RADIOS];
    unsigned int num_radios;
    if (!wifi_em_refresh_tx_power(tx_power, &num_radios)) {
        wifi_util_error_print(WIFI_EM, "%s:%d: transmit power unavailable; retry GET\n",
            __func__, __LINE__);
        return bus_error_general;
    }

    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    if (wifi_mgr == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Wi-Fi manager unavailable\n", __func__, __LINE__);
        return bus_error_general;
    }
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;
    const unsigned int num_radio_interfaces =
        sizeof(wifi_prop->radio_interface_map) / sizeof(wifi_prop->radio_interface_map[0]);
    if (num_radios > EM_MAX_RADIO_PER_AGENT) {
        wifi_util_error_print(WIFI_EM, "%s:%d: radio count %u exceeds response capacity\n",
            __func__, __LINE__, num_radios);
        return bus_error_general;
    }

    em_tx_power_response_t response = { 0 };
    response.radio_count = num_radios;
    const size_t response_len = offsetof(em_tx_power_response_t, radios) +
        num_radios * sizeof(response.radios[0]);
    for (unsigned int i = 0; i < num_radios; i++) {
        bool ruid_found = false;
        for (unsigned int j = 0; j < num_radio_interfaces; j++) {
            radio_interface_mapping_t *radio_interface = &wifi_prop->radio_interface_map[j];
            if (radio_interface->radio_index == i &&
                mac_address_from_name(radio_interface->interface_name, response.radios[i].ruid) ==
                    RETURN_OK) {
                ruid_found = true;
                break;
            }
        }
        if (!ruid_found) {
            wifi_util_error_print(WIFI_EM, "%s:%d: unable to find RUID for radio_index=%u\n",
                __func__, __LINE__, i);
            return bus_error_general;
        }

        uint32_t tx_power_bits = (uint32_t)tx_power[i];
        memcpy(&response.radios[i].tx_power, &tx_power_bits, sizeof(tx_power_bits));
    }

    unsigned char *response_bytes = malloc(response_len);
    if (response_bytes == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: failed to allocate TX power response\n", __func__,
            __LINE__);
        return bus_error_general;
    }
    memcpy(response_bytes, &response, response_len);

    p_data->data_type = bus_data_type_bytes;
    p_data->raw_data.bytes = response_bytes;
    p_data->raw_data_len = (uint32_t)response_len;
    return bus_error_success;
}

// Helper function to add a pending block to the tracking list
static int add_pending_block(kick_details_t *kick_details)
{
    pending_block_node_t *node = (pending_block_node_t *)malloc(sizeof(pending_block_node_t));
    if (!node) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to allocate memory for pending block node\n",
            __func__, __LINE__);
        return RETURN_ERR;
    }
    node->kick_details = kick_details;

    pthread_mutex_lock(&pending_blocks_lock);
    node->next = pending_blocks_head;
    pending_blocks_head = node;
    pthread_mutex_unlock(&pending_blocks_lock);

    return RETURN_OK;
}

static kick_details_t *find_remove_and_cancel_pending_block(int vap_index, const char *sta_mac)
{
    pthread_mutex_lock(&pending_blocks_lock);

    pending_block_node_t *current = pending_blocks_head;
    pending_block_node_t *prev = NULL;

    while (current) {

        if (current->kick_details && current->kick_details->vap_index == vap_index &&
            current->kick_details->kick_list &&
            strcmp(current->kick_details->kick_list, sta_mac) == 0) {

            if (prev)
                prev->next = current->next;
            else
                pending_blocks_head = current->next;

            kick_details_t *result = current->kick_details;

            free(current);

            pthread_mutex_unlock(&pending_blocks_lock);

            return result;
        }

        prev = current;
        current = current->next;
    }

    pthread_mutex_unlock(&pending_blocks_lock);

    return NULL;
}

// Helper function to remove a pending block by pointer (when timer fires)
static bool remove_pending_block(kick_details_t *kick_details)
{
    bool removed = false;

    pthread_mutex_lock(&pending_blocks_lock);

    pending_block_node_t *current = pending_blocks_head;
    pending_block_node_t *prev = NULL;

    while (current) {
        if (current->kick_details == kick_details) {
            // Found a match, remove from list
            if (prev) {
                prev->next = current->next;
            } else {
                pending_blocks_head = current->next;
            }
            free(current);
            removed = true;
            break;
        }
        prev = current;
        current = current->next;
    }

    pthread_mutex_unlock(&pending_blocks_lock);
    return removed;
}

static int acl_block_start(int vap_index)
{
    int rc = RETURN_OK;

    if (vap_index < 0 || vap_index >= MAX_TRACKED_VAPS) {
        return RETURN_ERR;
    }

    pthread_mutex_lock(&g_vap_acl_lock);

    vap_acl_state_t *state = &g_vap_acl_state[vap_index];

    if (state->active_blocks == 0) {

        wifi_vap_info_t *vap_info = getVapInfo(vap_index);

        if (vap_info == NULL) {
            pthread_mutex_unlock(&g_vap_acl_lock);
            return RETURN_ERR;
        }

        if (vap_info->u.bss_info.mac_filter_enable) {
            state->original_filter_mode =
                (vap_info->u.bss_info.mac_filter_mode == wifi_mac_filter_mode_black_list) ? 2 : 1;
        } else {
            state->original_filter_mode = 0;
        }

        state->mode_saved = true;

        if (state->original_filter_mode != 2) {
            rc = wifi_hal_setApMacAddressControlMode(vap_index, 2);

            if (rc != RETURN_OK) {
                state->mode_saved = false;
                pthread_mutex_unlock(&g_vap_acl_lock);
                return RETURN_ERR;
            }
        }
    }

    state->active_blocks++;

    pthread_mutex_unlock(&g_vap_acl_lock);

    return RETURN_OK;
}

static void acl_block_end(int vap_index)
{
    if (vap_index < 0 || vap_index >= MAX_TRACKED_VAPS) {
        return;
    }

    pthread_mutex_lock(&g_vap_acl_lock);

    vap_acl_state_t *state = &g_vap_acl_state[vap_index];

    if (state->active_blocks > 0) {
        state->active_blocks--;
    }

    if (state->active_blocks == 0 && state->mode_saved) {
        int rc = wifi_hal_setApMacAddressControlMode(vap_index, state->original_filter_mode);
        if (rc == RETURN_OK) {
            state->mode_saved = false;
        } else {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d Failed to restore ACL mode for vap %d (mode %d), rc:%d\n", __func__,
                __LINE__, vap_index, state->original_filter_mode, rc);
        }
    }

    pthread_mutex_unlock(&g_vap_acl_lock);
}

static int del_acl_cb(void *arg)
{
    if (!arg) {
        return -1;
    }

    kick_details_t *d = (kick_details_t *)arg;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Callback Del ACL, vap_index:%d, MAC: %s\n", __func__,
        __LINE__, d->vap_index, d->kick_list ? d->kick_list : "NULL");

    // Remove from pending blocks list first (also synchronizes with pending_blocks_lock users)
    remove_pending_block(d);

    if (d->cancelled_by_unblock) {

        acl_block_end(d->vap_index);

        free(d->kick_list);
        free(d);

        return 0;
    }

    INT rc = wifi_hal_delHostapdDenyAclDevice(d->vap_index, d->kick_list);

    if (rc != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d Failed to delete ACL device (vap_index:%d, mac:%s), rc:%d\n", __func__, __LINE__,
            d->vap_index, d->kick_list ? d->kick_list : "NULL", rc);
    }
    acl_block_end(d->vap_index);

    free(d->kick_list);
    free(d);
    return (int)rc;
}

static bus_error_t parse_client_assoc_ctrl_json(const char *json_str, bssid_t *bssid,
    unsigned char *assoc_control, unsigned short *validity_period,
    char sta_mac_list[][MAC_ADDR_STR_LEN], unsigned int *sta_count)
{
    cJSON *root = NULL, *req_obj = NULL, *sta_array = NULL, *mac_item = NULL;
    cJSON *bssid_obj = NULL, *assoc_obj = NULL, *validity_obj = NULL;
    unsigned int count = 0;

    if (!json_str || !bssid || !assoc_control || !validity_period || !sta_mac_list || !sta_count) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid parameters\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }

    *sta_count = 0;

    root = cJSON_Parse(json_str);
    if (!root) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to parse JSON\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }

    req_obj = cJSON_GetObjectItem(root, "ClientAssocCtrlRequest");
    if (!req_obj || !cJSON_IsObject(req_obj)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d ClientAssocCtrlRequest object not found\n",
            __func__, __LINE__);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }

    bssid_obj = cJSON_GetObjectItem(req_obj, "Bssid");
    if (!bssid_obj || !cJSON_IsString(bssid_obj) || !bssid_obj->valuestring) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Bssid field not found or invalid\n", __func__,
            __LINE__);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }

    {
        struct ether_addr bssid_ea;
        if (ether_aton_r(bssid_obj->valuestring, &bssid_ea) == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to parse BSSID: %s\n", __func__,
                __LINE__, bssid_obj->valuestring);
            cJSON_Delete(root);
            return bus_error_invalid_input;
        }
        memcpy(*bssid, bssid_ea.ether_addr_octet, sizeof(*bssid));
    }

    assoc_obj = cJSON_GetObjectItem(req_obj, "AssocControl");
    if (!assoc_obj || !cJSON_IsNumber(assoc_obj)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d AssocControl field not found or invalid\n",
            __func__, __LINE__);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }
    if (assoc_obj->valueint < 0 || assoc_obj->valueint > UINT8_MAX ||
        assoc_obj->valuedouble != (double)assoc_obj->valueint) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d AssocControl out of range or non-integer: %f\n",
            __func__, __LINE__, assoc_obj->valuedouble);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }
    *assoc_control = (unsigned char)assoc_obj->valueint;

    validity_obj = cJSON_GetObjectItem(req_obj, "ValidityPeriod");
    if (!validity_obj || !cJSON_IsNumber(validity_obj)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d ValidityPeriod field not found or invalid\n",
            __func__, __LINE__);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }
    if (validity_obj->valuedouble < 0 || validity_obj->valuedouble > UINT16_MAX ||
        validity_obj->valuedouble != validity_obj->valueint) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid ValidityPeriod: %g\n", __func__, __LINE__,
            validity_obj->valuedouble);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }
    *validity_period = (unsigned short)validity_obj->valueint;

    sta_array = cJSON_GetObjectItem(req_obj, "StaMacList");
    if (!sta_array || !cJSON_IsArray(sta_array)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d StaMacList array not found or invalid\n", __func__,
            __LINE__);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }

    cJSON_ArrayForEach(mac_item, sta_array) {
        if (count >= MAX_STA_COUNT_JSON) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d STA count exceeds maximum (%d)\n", __func__,
                __LINE__, MAX_STA_COUNT_JSON);
            cJSON_Delete(root);
            return bus_error_invalid_input;
        }

        if (!cJSON_IsString(mac_item) || !mac_item->valuestring) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid STA MAC entry in array\n", __func__,
                __LINE__);
            cJSON_Delete(root);
            return bus_error_invalid_input;
        }

        struct ether_addr ea;
        if (ether_aton_r(mac_item->valuestring, &ea) == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid STA MAC format: %s\n", __func__,
                __LINE__, mac_item->valuestring);
            cJSON_Delete(root);
            return bus_error_invalid_input;
        }

        to_mac_str((unsigned char *)ea.ether_addr_octet, sta_mac_list[count]);
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d Parsed STA MAC[%d]: %s\n", __func__, __LINE__, count,
            sta_mac_list[count]);
        count++;
    }

    if (count == 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d No valid STA MAC addresses found in StaMacList\n",
            __func__, __LINE__);
        cJSON_Delete(root);
        return bus_error_invalid_input;
    }

    *sta_count = count;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Successfully parsed %d STA MAC addresses\n", __func__,
        __LINE__, count);

    cJSON_Delete(root);
    return bus_error_success;
}

static bus_error_t cacr_set_client_acl_rules(char *event_name, raw_data_t *p_data,
    bus_user_data_t *userData)
{
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d Received Client Assoc Ctrl Event from Agent\n", __func__,
        __LINE__);

    (void)userData;
    int vap_index = -1;
    bool success = false;
    kick_details_t *kick_details = NULL;
    wifi_mgr_t *p_wifi_mgr = get_wifimgr_obj();
    mac_addr_str_t bssid_mac_str;
    wifi_ctrl_t *ctrl;
    ctrl = &p_wifi_mgr->ctrl;
    bus_error_t ret = bus_error_success;
    int rc = RETURN_OK;
    bssid_t bssid;
    unsigned char assoc_control = 0;
    unsigned short validity_period = 0;
    char sta_mac_list[MAX_STA_COUNT_JSON][MAC_ADDR_STR_LEN];
    unsigned int sta_count = 0;
    unsigned int i = 0;

    if (strcmp(event_name, WIFI_EM_CLIENT_ASSOC_CTRL_REQ) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Not EasyMesh client assoc ctrl event, %s\n",
            __func__, __LINE__, event_name);
        return bus_error_invalid_namespace;
    }

    if (p_data->data_type != bus_data_type_string) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d: Invalid Received:%s data type:%x (expected string)\n", __func__, __LINE__,
            event_name, p_data->data_type);
        return bus_error_invalid_input;
    }

    if (p_data->raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Invalid Received:%s raw_data.bytes is NULL\n",
            __func__, __LINE__, event_name);
        return bus_error_invalid_input;
    }

    // Parse JSON subdoc (raw_data.bytes is not guaranteed to be NUL-terminated)
    char *json_buf = (char *)calloc(1, p_data->raw_data_len + 1);
    if (json_buf == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to allocate JSON buffer\n", __func__,
            __LINE__);
        return bus_error_out_of_resources;
    }
    memcpy(json_buf, p_data->raw_data.bytes, p_data->raw_data_len);

    memset(sta_mac_list, 0, sizeof(sta_mac_list));
    ret = parse_client_assoc_ctrl_json(json_buf, &bssid, &assoc_control, &validity_period,
        sta_mac_list, &sta_count);
    free(json_buf);
    if (ret != bus_error_success) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to parse client assoc ctrl JSON\n", __func__,
            __LINE__);
        return ret;
    }

    vap_index = em_get_vap_index_from_bssid(bssid);
    if (vap_index == RETURN_ERR) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid BSSID %s, unable to resolve vap index\n",
            __func__, __LINE__, to_mac_str(bssid, bssid_mac_str));
        return bus_error_invalid_input;
    }

    // Process each STA in the list
    for (i = 0; i < sta_count; i++) {
        wifi_util_dbg_print(WIFI_CTRL,
            "%s:%d Processing STA[%u]: %s, assoc_control: %u, validity_period: %u\n", __func__,
            __LINE__, i, sta_mac_list[i], assoc_control, validity_period);

        /* perform the actual block/disassociation as specified */
        if (assoc_control == 0x00) { /* block */

            int existing_timer_id = -1;
            pthread_mutex_lock(&pending_blocks_lock);
            for (pending_block_node_t *cur = pending_blocks_head; cur; cur = cur->next) {
                if (cur->kick_details && !cur->kick_details->cancelled_by_unblock &&
                    cur->kick_details->vap_index == vap_index && cur->kick_details->kick_list &&
                    strcmp(cur->kick_details->kick_list, sta_mac_list[i]) == 0) {
                    existing_timer_id = cur->kick_details->timer_id;
                    break;
                }
            }
            pthread_mutex_unlock(&pending_blocks_lock);
            if (existing_timer_id > 0) {

                wifi_util_dbg_print(WIFI_CTRL, "%s:%d STA %s already blocked, extending timer\n",
                    __func__, __LINE__, sta_mac_list[i]);

                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);

                if (scheduler_update_timer_task_interval(ctrl->sched, existing_timer_id,
                        validity_period * 1000) != RETURN_OK ||
                    scheduler_update_timeout(ctrl->sched, existing_timer_id, now) != RETURN_OK) {
                    ret = bus_error_general;
                    goto cleanup;
                }

                continue;
            }

            kick_details = (kick_details_t *)malloc(sizeof(kick_details_t));
            if (!kick_details) {
                wifi_util_error_print(WIFI_CTRL,
                    "%s:%d Failed to allocate memory for kick_details\n", __func__, __LINE__);
                ret = bus_error_out_of_resources;
                // continue;
                goto cleanup;
            }

            memset(kick_details, 0, sizeof(kick_details_t));

            kick_details->cancelled_by_unblock = false;
            kick_details->timer_id = -1; // Initialize to invalid ID

            wifi_util_dbg_print(WIFI_CTRL, "%s:%d Blocking STA %s on BSSID %s for %u seconds\n",
                __func__, __LINE__, sta_mac_list[i], to_mac_str(bssid, bssid_mac_str),
                validity_period);

            if (acl_block_start(vap_index) != RETURN_OK) {
                wifi_util_error_print(WIFI_CTRL,
                    "%s:%d Failed to enable blacklist mode for vap %d\n", __func__, __LINE__,
                    vap_index);
                ret = bus_error_general;
                goto cleanup;
            }

            success = (wifi_hal_addHostapdDenyAclDevice(vap_index, sta_mac_list[i]) == RETURN_OK);
            if (!success) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to add ACL device on vap %d\n",
                    __func__, __LINE__, vap_index);
                ret = bus_error_general;
                acl_block_end(vap_index);
                goto cleanup;
            }

            kick_details->vap_index = vap_index;
            kick_details->kick_list = strdup(sta_mac_list[i]);
            if (!kick_details->kick_list) {
                // Roll back ACL add due to strdup failure
                if (wifi_hal_delHostapdDenyAclDevice(vap_index, sta_mac_list[i]) != RETURN_OK) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d Failed to roll back ACL device on vap %d\n", __func__, __LINE__,
                        vap_index);
                }
                ret = bus_error_out_of_resources;
                acl_block_end(vap_index);
                goto cleanup;
            }

            rc = scheduler_add_timer_task(ctrl->sched, TRUE, &kick_details->timer_id, del_acl_cb,
                kick_details, validity_period * 1000, 1, FALSE);
            if (rc != RETURN_OK) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to schedule timer task for vap %d\n",
                    __func__, __LINE__, vap_index);

                success = (wifi_hal_delHostapdDenyAclDevice(vap_index, sta_mac_list[i]) ==
                    RETURN_OK);
                if (!success) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d Failed to delete ACL device on vap %d\n", __func__, __LINE__,
                        vap_index);
                }

                free(kick_details->kick_list);
                kick_details->kick_list = NULL;
                ret = bus_error_general;
                acl_block_end(vap_index);
                goto cleanup;
            }
            // Add to pending blocks list for tracking
            if (add_pending_block(kick_details) != RETURN_OK) {
                /* We couldn't track this block, so roll back the ACL entry and expedite timer
                 * cleanup to restore the original filter mode and free kick_details safely via
                 * del_acl_cb().
                 */
                kick_details->cancelled_by_unblock = true;

                if (wifi_hal_delHostapdDenyAclDevice(vap_index, sta_mac_list[i]) != RETURN_OK) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d Failed to delete ACL device on vap %d\n", __func__, __LINE__,
                        vap_index);
                }

                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                (void)scheduler_update_timer_task_interval(ctrl->sched, kick_details->timer_id, 1);
                (void)scheduler_update_timeout(ctrl->sched, kick_details->timer_id, now);

                /* del_acl_cb() will call acl_block_end() and free kick_details */
                kick_details = NULL;

                ret = bus_error_out_of_resources;
                goto cleanup;
            }
            /* ownership transferred to timer/pending list */
            kick_details = NULL;
        } else {
            kick_details_t *pending = find_remove_and_cancel_pending_block(vap_index,
                sta_mac_list[i]);

            // if sta already block then removed it from acl list
            success = (wifi_hal_delHostapdDenyAclDevice(vap_index, sta_mac_list[i]) == RETURN_OK);
            if (!success) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to delete ACL device on vap %d\n",
                    __func__, __LINE__, vap_index);
                if (pending && add_pending_block(pending) != RETURN_OK) {
                    wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to add pending\n", __func__,
                        __LINE__);
                }
                ret = bus_error_general;
                goto cleanup;
            }

            if (pending) {

                int tid = pending->timer_id;
                pending->cancelled_by_unblock = true;

                /* Do not cancel the timer: the scheduler frees only the timer_task, not tt->arg.
                 * Expedite del_acl_cb() so it can run acl_block_end() and free kick_details.
                 */
                if (tid > 0) {
                    struct timespec now;
                    clock_gettime(CLOCK_MONOTONIC, &now);
                    (void)scheduler_update_timer_task_interval(ctrl->sched, tid, 1);
                    (void)scheduler_update_timeout(ctrl->sched, tid, now);
                }

                /* del_acl_cb() owns cleanup */
            }
        }
    }
    return bus_error_success;

cleanup:
    if (kick_details) {
        free(kick_details->kick_list);
        free(kick_details);
    }
    return ret;
}

bus_error_t set_disconn_steady_state(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)p_data;
    (void)user_data;

    if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_element_name_missing;
    }

    bool do_set_disconn_steady_state = true;
    push_event_to_ctrl_queue((char *)&do_set_disconn_steady_state, (unsigned int)sizeof(bool),
        wifi_event_type_command, wifi_event_type_toggle_disconn_steady_state, NULL);

    return bus_error_success;
}

bus_error_t set_disconn_scan_none_state(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{

    (void)p_data;
    (void)user_data;
    if (!name) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d property name is not found\r\n", __FUNCTION__,
            __LINE__);
        return bus_error_element_name_missing;
    }

    bool do_set_disconn_steady_state = false;
    push_event_to_ctrl_queue((char *)&do_set_disconn_steady_state, (unsigned int)sizeof(bool),
        wifi_event_type_command, wifi_event_type_toggle_disconn_steady_state, NULL);

    return bus_error_success;
}

static int em_send_action_frame(void *data)
{
    unsigned int op_class;
    char country[8] = { 0 };
    char client_mac[32];
    char bssid_str[32];
    unsigned int global_op_class;
    UCHAR out_dialog = rand() % 256;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;

    beacon_query_params_t *query = (beacon_query_params_t *)data;
    wifi_BeaconRequest_t *params = &query->data;
    int ap_index;

    /* The request goes out on the BSS the STA is associated to (its association
     * link for an MLD); params->bssid is the BSS the STA is asked to measure and
     * is passed to the HAL as-is. */
    ap_index = get_ap_index_from_clientmac(query->sta_mac);

    to_mac_str((unsigned char *)query->sta_mac, client_mac);
    to_mac_str((unsigned char *)params->bssid, bssid_str);
    wifi_util_dbg_print(WIFI_EM,
        "%s:%d: Sending beacon query action frame for mac %s with ap_index %d bssid:%s\n", __func__,
        __LINE__, client_mac, ap_index, bssid_str);
    if (ap_index < 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d STA %s is not associated to any BSS\n", __func__,
            __LINE__, client_mac);
        return RETURN_ERR;
    }

    unsigned int radio_index = get_radio_index_for_vap_index(wifi_prop, ap_index);
    wifi_radio_operationParam_t *radio_oper_param =
        (wifi_radio_operationParam_t *)get_wifidb_radio_map(radio_index);

    if (radio_oper_param == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d Unable to get radio params with radio_index:%d\n",
            __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }

    if (RETURN_OK != get_coutry_str_from_code(radio_oper_param->countryCode, country)) {
        wifi_util_error_print(WIFI_EM, "%s:%d Unable to read country code\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    op_class = radio_oper_param->operatingClass;
    global_op_class = country_to_global_op_class(country, op_class);
    wifi_util_dbg_print(WIFI_EM,
        "%s:%d Beacon request opClass:%u channel:%u radio_opClass:%u radio_channel:%u "
        "global_radio_opClass:%u\n",
        __func__, __LINE__, params->opClass, params->channel, op_class, radio_oper_param->channel,
        global_op_class);

    /* Normalize the controller-supplied opClass to a global op_class first. */
    if (params->opClass != 0) {
        unsigned int normalized = country_to_global_op_class(country, params->opClass);
        if (normalized != params->opClass) {
            wifi_util_dbg_print(WIFI_EM,
                "%s:%d Normalizing beacon request opClass from %u to global opClass %u\n", __func__,
                __LINE__, params->opClass, normalized);
            params->opClass = normalized;
        }
    }

    /* Validate band coherence: global op_classes 81-84 are 2.4 GHz (channels 1-14);
     * op_classes 115-130 are 5 GHz (channels >= 36).
     * If the channel doesn't match the op_class band, fall back to the radio's
     * own operating class and channel so the HAL accepts the request. */
    bool chan_is_2g = (params->channel >= 1 && params->channel <= 14);
    bool opclass_is_2g = (params->opClass >= 81 && params->opClass <= 84);
    bool opclass_is_5g = (params->opClass >= 115 && params->opClass <= 130);
    bool band_mismatch = (chan_is_2g && opclass_is_5g) || (!chan_is_2g && opclass_is_2g) ||
        /* op_class not a known global class (e.g. country-local class) */
        (params->opClass != 0 && !opclass_is_2g && !opclass_is_5g && params->opClass < 131);
    if (band_mismatch) {
        wifi_util_dbg_print(WIFI_EM,
            "%s:%d opClass:%u channel:%u band mismatch, overriding with radio opClass:%u "
            "channel:%u\n",
            __func__, __LINE__, params->opClass, params->channel, global_op_class,
            radio_oper_param->channel);
        params->opClass = global_op_class;
        params->channel = radio_oper_param->channel;
    }

    /* channel=255 requires a Channel Report subelement listing primary channels.
     * If one is present (now containing correct 20 MHz primary channels), use it
     * and align the outer op_class to match so the STA scans all listed channels.
     * Without a channel report, fall back to the radio's own primary channel. */
    if (params->channel == 255) {
        if (params->channelReportPresent) {
            params->opClass = params->channelReport.opClass;
            wifi_util_dbg_print(WIFI_EM,
                "%s:%d channel=255 with channelReport opClass=%u, STA will scan listed channels\n",
                __func__, __LINE__, params->opClass);
        } else {
            params->opClass = global_op_class;
            params->channel = radio_oper_param->channel;
            wifi_util_dbg_print(WIFI_EM,
                "%s:%d channel=255 without channelReport, falling back to radio channel=%u "
                "opClass=%u\n",
                __func__, __LINE__, params->channel, params->opClass);
        }
    }

    if (wifi_hal_setRMBeaconRequest(ap_index, query->sta_mac, params, &out_dialog) !=
        WIFI_HAL_SUCCESS) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Failed to send RM Beacon Request (ap_index=%d)\n",
            __func__, __LINE__, ap_index);
        return RETURN_ERR;
    }
    wifi_util_dbg_print(WIFI_EM, "%s:%d: dialogue token is %d\n", __func__, __LINE__, out_dialog);

    return 0;
}

static bus_error_t send_beacon_query(char *event_name, raw_data_t *p_data,
    bus_user_data_t *user_data)
{
    (void)user_data;

    if (strcmp(event_name, WIFI_EM_BEACON_QUERY) != 0) {
        wifi_util_error_print(WIFI_EM, "%s:%d Not EasyMesh beacon query event, %s\n", __func__,
            __LINE__, event_name);
        return bus_error_invalid_namespace;
    }

    if (p_data->data_type != bus_data_type_bytes) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Invalid Received:%s data type:%x\n", __func__,
            __LINE__, event_name, p_data->data_type);
        return bus_error_invalid_input;
    }

    if (p_data->raw_data.bytes == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Invalid Received:%s raw_data.bytes is NULL\n",
            __func__, __LINE__, event_name);
        return bus_error_invalid_input;
    }

    if (p_data->raw_data_len < sizeof(beacon_query_params_t)) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d: Invalid Received:%s raw_data_len:%u expected at least:%zu\n", __func__,
            __LINE__, event_name, p_data->raw_data_len, sizeof(beacon_query_params_t));
        return bus_error_invalid_input;
    }

    beacon_query_params_t query;
    memcpy(&query, p_data->raw_data.bytes, sizeof(query));

    // now create map for response and send
    if (em_send_action_frame(&query) != RETURN_OK) {
        wifi_util_error_print(WIFI_EM, "%s:%d: Failed to send beacon query action frame\n",
            __func__, __LINE__);
        return bus_error_general;
    }
    return bus_error_success;
}

void em_beacon_report_frame_event(wifi_app_t *apps, void *data)
{
    wifi_app_t *wifi_app = NULL;

    if (data == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NULL Pointer \n", __func__, __LINE__);
        return;
    }

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_apps_mgr_t *apps_mgr;

    if (ctrl == NULL) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d NULL Pointer \n", __func__, __LINE__);
        free(data);
        return;
    }

    apps_mgr = &ctrl->apps_mgr;

    wifi_app = get_app_by_inst(apps_mgr, wifi_app_inst_easymesh);
    if (wifi_app == NULL) {
        wifi_util_error_print(WIFI_EM, "%s:%d NULL Pointer \n", __func__, __LINE__);
        free(data);
        return;
    }

    em_beacon_report_publish(&wifi_app->ctrl->handle, data);
}

int em_init(wifi_app_t *app, unsigned int create_flag)
{
    int rc = RETURN_OK;
    char *component_name = "WifiEM";
    int num_elements;
    em_config_t *policy_config = &app->data.u.em_data.em_config;

    bus_data_element_t dataElements[] = {
        { WIFI_EM_GET_TX_POWER,             bus_element_type_property, { get_tx_power, NULL, NULL, NULL, NULL, NULL },       slow_speed,
         ZERO_TABLE,                                                                                                                                 { bus_data_type_bytes, false, 0, 0, 0, NULL }   },
        { WIFI_EM_MONITOR_DONE,             bus_element_type_property, { get_monitor_done, NULL, NULL, NULL, NULL, NULL },
         slow_speed,                                                                                                                     ZERO_TABLE, { bus_data_type_boolean, false, 0, 0, 0, NULL } },
        { WIFI_EM_CHANNEL_SCAN_REQUEST,     bus_element_type_method,   { NULL, start_channel_scan, NULL, NULL, NULL, NULL },
         slow_speed,                                                                                                                     ZERO_TABLE, { bus_data_type_bytes, true, 0, 0, 0, NULL }   },
        { WIFI_SET_DISCONN_STEADY_STATE,    bus_element_type_method,
         { NULL, set_disconn_steady_state, NULL, NULL, NULL, NULL },                                         slow_speed, ZERO_TABLE,
         { bus_data_type_none, true, 0, 0, 0, NULL }                                                                                                                                },
        { WIFI_SET_DISCONN_SCAN_NONE_STATE, bus_element_type_method,
         { NULL, set_disconn_scan_none_state, NULL, NULL, NULL, NULL },                                      slow_speed, ZERO_TABLE,
         { bus_data_type_none, true, 0, 0, 0, NULL }                                                                                                                                },
        { WIFI_EM_CHANNEL_SCAN_REPORT,      bus_element_type_event,
         { NULL, NULL, NULL, NULL, NULL, NULL },                                                             slow_speed, ZERO_TABLE,
         { bus_data_type_bytes, false, 0, 0, 0, NULL }                                                                                                                              },
        { WIFI_EM_BEACON_QUERY,             bus_element_type_method,
         { NULL, send_beacon_query, NULL, NULL, NULL, NULL },                                                slow_speed, ZERO_TABLE,
         { bus_data_type_bytes, true, 0, 0, 0, NULL }                                                                                                                               },
        { WIFI_EM_BEACON_REPORT,            bus_element_type_method, { NULL, NULL, NULL, NULL, NULL, NULL },
         slow_speed,                                                                                                     ZERO_TABLE, { bus_data_type_string, false, 0, 0, 0, NULL } },
        { WIFI_EM_STA_LINK_METRICS_REPORT,  bus_element_type_method,
         { NULL, NULL, NULL, NULL, NULL, NULL },                                                             slow_speed, ZERO_TABLE,
         { bus_data_type_string, false, 0, 0, 0, NULL }                                                                                                                             },
        { WIFI_EM_ASSOCIATION_STATUS,       bus_element_type_method,
         { NULL, NULL, NULL, NULL, NULL, NULL },                                                             slow_speed, ZERO_TABLE,
         { bus_data_type_byte, false, 0, 0, 0, NULL }                                                                                                                               },
        { WIFI_EM_REPORT_CONNECTION_STATUS, bus_element_type_method,
         { NULL, NULL, NULL, NULL, NULL, NULL },                                                             slow_speed, ZERO_TABLE,
         { bus_data_type_bytes, false, 0, 0, 0, NULL }                                                                                                                              },
        { WIFI_EM_AP_METRICS_REPORT,        bus_element_type_method,
         { NULL, NULL, NULL, NULL, NULL, NULL },                                                             slow_speed, ZERO_TABLE,
         { bus_data_type_string, false, 0, 0, 0, NULL }                                                                                                                             },
        { WIFI_EM_CLIENT_ASSOC_CTRL_REQ,    bus_element_type_method,
         { NULL, cacr_set_client_acl_rules, NULL, NULL, NULL, NULL },                                                        slow_speed, ZERO_TABLE,
         { bus_data_type_string, true, 0, 0, 0, NULL }                                                                                                                                              },
        { WIFI_EM_FAILED_CONNECTION,        bus_element_type_event,    { NULL, NULL, NULL, NULL, NULL, NULL },               slow_speed,
         ZERO_TABLE,                                                                                                                                 { bus_data_type_string, false, 0, 0, 0, NULL } },
        { WIFI_EM_CLIENT_DISASSOC_STATS,    bus_element_type_event,    { NULL, NULL, NULL, NULL, NULL, NULL },               slow_speed,
         ZERO_TABLE,                                                                                                                                 { bus_data_type_string, false, 0, 0, 0, NULL }  },
        { WIFI_EM_BACKHAUL_STEER,           bus_element_type_method,   { NULL, em_backhaul_steer, NULL, NULL, NULL, NULL },
         slow_speed,                                                                                                                     ZERO_TABLE, { bus_data_type_bytes, true, 0, 0, 0, NULL }    }
    };

    policy_config->btm_steering_dslw_policy.sta_count = 0;
    policy_config->local_steering_dslw_policy.sta_count = 0;
    policy_config->radio_metrics_policies.radio_count = 0;

    if (app_init(app, create_flag) != 0) {
        return RETURN_ERR;
    }

    client_type_info.sta_client_type.client_type_map = hash_map_create();

    ap_report_cache_init();

    rc = get_bus_descriptor()->bus_open_fn(&app->handle, component_name);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_EM,
            "%s:%d bus: bus_open_fn open failed for component:%s, rc:%d\n", __func__, __LINE__,
            component_name, rc);
        return RETURN_ERR;
    }

    num_elements = (sizeof(dataElements) / sizeof(bus_data_element_t));

    rc = get_bus_descriptor()->bus_reg_data_element_fn(&app->ctrl->handle, dataElements,
        num_elements);
    if (rc != bus_error_success) {
        wifi_util_dbg_print(WIFI_EM, "%s:%d bus_reg_data_element_fn failed, rc:%d\n", __func__,
            __LINE__, rc);
    } else {
        wifi_util_info_print(WIFI_EM, "%s:%d Apps bus_regDataElement success\n", __func__,
            __LINE__);
    }

    wifi_util_info_print(WIFI_EM, "%s:%d: Init em app %s\n", __func__, __LINE__,
        rc ? "failure" : "success");

    return rc;
}

int em_event(wifi_app_t *app, wifi_event_t *event)
{
    switch (event->event_type) {
    case wifi_event_type_hal_ind:
        handle_em_hal_event(app, event->sub_type, event->u.core_data.msg);
        break;
    case wifi_event_type_webconfig:
        handle_em_webconfig_event(app, event);
        break;
    case wifi_event_type_monitor:
        monitor_event_em(app, event);
        break;
    case wifi_event_type_command:
        handle_em_command_event(app, event);
        break;
    default:
        break;
    }
    return RETURN_OK;
}

int em_deinit(wifi_app_t *app)
{
    void *tmp_data = NULL;
    mac_addr_str_t mac_str;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    wifi_util_info_print(WIFI_EM, "%s:%d: em-app deinit\n", __func__, __LINE__);

    sta_client_info_t *t_sta_data = (sta_client_info_t *)hash_map_get_first(
        client_type_info.sta_client_type.client_type_map);
    while (t_sta_data != NULL) {
        memset(mac_str, 0, sizeof(mac_addr_str_t));
        to_mac_str((unsigned char *)t_sta_data->mac_addr, mac_str);
        tmp_data = (sta_client_info_t *)hash_map_remove(
            client_type_info.sta_client_type.client_type_map, mac_str);
        if (tmp_data != NULL) {
            free(tmp_data);
        }
        t_sta_data = hash_map_get_next(client_type_info.sta_client_type.client_type_map,
            t_sta_data);
    }
    hash_map_destroy(client_type_info.sta_client_type.client_type_map);

    // Cancel and free any pending block timers/entries before destroying the mutex
    pthread_mutex_lock(&pending_blocks_lock);
    pending_block_node_t *node = pending_blocks_head;
    pending_blocks_head = NULL;
    pthread_mutex_unlock(&pending_blocks_lock);

    while (node) {
        pending_block_node_t *next = node->next;
        if (node->kick_details) {
            if (node->kick_details->timer_id > 0) {
                scheduler_cancel_timer_task(ctrl->sched, node->kick_details->timer_id);
            }

            wifi_hal_delHostapdDenyAclDevice(node->kick_details->vap_index,
                node->kick_details->kick_list);

            acl_block_end(node->kick_details->vap_index);

            free(node->kick_details->kick_list);
            free(node->kick_details);
        }
        free(node);
        node = next;
    }

    pthread_mutex_destroy(&pending_blocks_lock);
    pthread_mutex_destroy(&g_vap_acl_lock);
    return RETURN_OK;
}
