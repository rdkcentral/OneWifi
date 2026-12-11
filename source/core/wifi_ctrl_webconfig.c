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
#include <string.h> /* strdup() */
#include <stdlib.h>
#include "const.h"
#include "wifi_hal.h"
#include "wifi_ctrl.h"
#include "wifi_mgr.h"
#include "wifi_stubs.h"
#include "wifi_util.h"
#include <cjson/cJSON.h>
#include "scheduler.h"
#include <trower-base64/base64.h>
#include <unistd.h>
#include <pthread.h>
#include <strings.h>
#ifdef WEBCONFIG_TESTS_OVER_QUEUE
#include "wifi_webconfig_consumer.h"
#endif
#include <fcntl.h>
#define OW_CONF_BARRIER_TIMEOUT_MSEC (60 * 1000)
#define SSID_MAX_LEN (64)
#define KEY_MAX_LEN (256)
bool is_sta_set = false;
#define UWM_NETWORK_SSID_FORMAT "Device.WiFi.DataElements.Network.SSID.%u.%s"
#define UWM_NETWORK_SSID_LIMIT 5
#define UWM_KEY_LEN sizeof(((wifi_vap_info_t *)0)->u.bss_info.security.u.key.key)
int webconfig_hal_vap_apply_by_name(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data,
    char **vap_names, unsigned int size);

static bool read_uwm_string(wifi_ctrl_t *ctrl, unsigned int instance, const char *property,
    char *result, size_t size)
{
    char path[128];
    raw_data_t data = {0};
    bus_error_t rc;
    int length;

    length = snprintf(path, sizeof(path), UWM_NETWORK_SSID_FORMAT, instance, property);
    if (length < 0 || (size_t)length >= sizeof(path)) {
        wifi_util_error_print(WIFI_CTRL, "%s: invalid UWM property path\n", __func__);
        return false;
    }
    rc = get_bus_descriptor()->bus_data_get_fn(&ctrl->handle, path, &data);
    if (rc != bus_error_success || data.data_type != bus_data_type_string ||
        data.raw_data.bytes == NULL || ((char *)data.raw_data.bytes)[0] == '\0' ||
        strnlen((char *)data.raw_data.bytes, size) >= size) {
        wifi_util_error_print(WIFI_CTRL,
            "USB_TETHER: failed to read %s (rc=%d type=%d; value missing, empty or too long)\n",
            path, rc, data.data_type);
        get_bus_descriptor()->bus_data_free_fn(&data);
        return false;
    }
    memcpy(result, data.raw_data.bytes, strlen((char *)data.raw_data.bytes) + 1);
    wifi_util_info_print(WIFI_CTRL, "USB_TETHER: RBUS read succeeded: %s\n", path);
    get_bus_descriptor()->bus_data_free_fn(&data);
    return true;
}

static bool get_fronthaul_ssid_from_rbus(wifi_ctrl_t *ctrl, unsigned int instance, char *ssid,
    size_t size)
{
    return read_uwm_string(ctrl, instance, "SSID", ssid, size);
}

static bool get_fronthaul_passphrase_from_rbus(wifi_ctrl_t *ctrl, unsigned int instance,
    char *passphrase, size_t size)
{
    static const char *const properties[] = { "Passphrase", "PassPhrase",
        "Security.KeyPassphrase" };

    for (size_t i = 0; i < sizeof(properties) / sizeof(properties[0]); i++) {
        if (read_uwm_string(ctrl, instance, properties[i], passphrase, size)) {
            return true;
        }
    }
    return false;
}

static void mark_uwm_haul_roles(const char *hauls, bool roles[3])
{
    char list[128], *item, *state;

    snprintf(list, sizeof(list), "%s", hauls);
    for (item = strtok_r(list, ",", &state); item != NULL; item = strtok_r(NULL, ",", &state)) {
        while (*item == ' ') {
            item++;
        }
        if (strcasecmp(item, "Fronthaul") == 0) roles[0] = true;
        if (strcasecmp(item, "IoT") == 0) roles[1] = true;
        if (strcasecmp(item, "Backhaul") == 0) roles[2] = true;
    }
}

int webconfig_fix_usb_tether_ssids(wifi_ctrl_t *ctrl)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    webconfig_subdoc_decoded_data_t *data;
    char names[3][WIFI_MAX_SSID_NAME_LEN] = {{0}};
    char passphrases[3][UWM_KEY_LEN] = {{0}};
    bool has_passphrase[3] = {false};
    char vap_names_storage[MAX_VAP][sizeof(((wifi_vap_info_t *)0)->vap_name)];
    char *vap_names[MAX_VAP];
    unsigned int count = 0;
    bool ready[3] = {false};
    bool missing = false;
    bool invalid = false;
    int result = RETURN_OK;

    wifi_util_info_print(WIFI_CTRL, "USB_TETHER: reading UWM SSID table\n");
    for (unsigned int instance = 1; instance <= UWM_NETWORK_SSID_LIMIT; instance++) {
        char hauls[128] = {0};
        bool roles[3] = {false};
        char ssid[WIFI_MAX_SSID_NAME_LEN] = {0};
        char passphrase[UWM_KEY_LEN] = {0};

        if (!read_uwm_string(ctrl, instance, "HaulType", hauls, sizeof(hauls))) {
            break;
        }
        mark_uwm_haul_roles(hauls, roles);
        wifi_util_info_print(WIFI_CTRL,
            "USB_TETHER: instance=%u HaulType=%s roles=%d/%d/%d\n",
            instance, hauls, roles[0], roles[1], roles[2]);
        if ((roles[0] || roles[1] || roles[2]) &&
            get_fronthaul_ssid_from_rbus(ctrl, instance, ssid, sizeof(ssid))) {
            bool got_passphrase = get_fronthaul_passphrase_from_rbus(ctrl, instance, passphrase,
                sizeof(passphrase));

            wifi_util_info_print(WIFI_CTRL,
                "USB_TETHER: instance=%u SSID=%s passphrase_available=%d (value hidden)\n",
                instance, ssid, got_passphrase);
            for (unsigned int role = 0; role < 3; role++) {
                if (roles[role] && !ready[role]) {
                    snprintf(names[role], sizeof(names[role]), "%s", ssid);
                    if (got_passphrase) {
                        snprintf(passphrases[role], sizeof(passphrases[role]), "%s", passphrase);
                        has_passphrase[role] = true;
                    }
                    ready[role] = true;
                }
            }
        }
        memset(passphrase, 0, sizeof(passphrase));
    }
    for (unsigned int role = 0; role < 3; role++) {
        if (ready[role]) {
            continue;
        }
        /* Only Fronthaul is required; providers such as the in-repo WFA one never expose IoT. */
        if (role == 0) {
            wifi_util_error_print(WIFI_CTRL, "%s: UWM SSID for required role %u is unavailable\n",
                __func__, role);
            missing = true;
        } else {
            wifi_util_info_print(WIFI_CTRL,
                "%s: UWM SSID for optional role %u is unavailable; its VAPs are left unchanged\n",
                __func__, role);
        }
    }
    data = calloc(1, sizeof(*data));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: could not allocate VAP configuration\n", __func__);
        return RETURN_ERR;
    }
    data->num_radios = getNumberRadios();
    for (unsigned int radio = 0; radio < data->num_radios; radio++) {
        data->radios[radio] = mgr->radio_config[radio];
        for (unsigned int vap = 0; vap < data->radios[radio].vaps.vap_map.num_vaps; vap++) {
            wifi_vap_info_t *config = &data->radios[radio].vaps.vap_map.vap_array[vap];
            wifi_vap_info_t *current = &mgr->radio_config[radio].vaps.vap_map.vap_array[vap];
            int role = isVapPrivate(config->vap_index) ? 0 :
                isVapXhs(config->vap_index) ? 1 :
                isVapMeshBackhaul(config->vap_index) ? 2 : -1;

            if (config->vap_mode != wifi_vap_mode_ap || role < 0 || !ready[role] ||
                isVapSTAMesh(config->vap_index)) {
                wifi_util_info_print(WIFI_CTRL,
                    "USB_TETHER: skipping VAP=%s index=%u role=%d\n",
                    config->vap_name, config->vap_index, role);
                continue;
            }
            if (has_passphrase[role] && config->u.bss_info.security.mode != wifi_security_mode_none &&
                (strlen(passphrases[role]) < MIN_PWD_LEN ||
                strlen(passphrases[role]) > MAX_PWD_LEN)) {
                wifi_util_error_print(WIFI_CTRL,
                    "USB_TETHER: invalid passphrase length for VAP=%s; keeping existing config\n",
                    config->vap_name);
                invalid = true;
                continue;
            }
            bool ssid_changed = strcmp(current->u.bss_info.ssid, names[role]) != 0;
            bool pass_changed = has_passphrase[role] &&
                strcmp(current->u.bss_info.security.u.key.key, passphrases[role]) != 0;
            wifi_util_info_print(WIFI_CTRL,
                "USB_TETHER: VAP=%s role=%d current_SSID=%s target_SSID=%s "
                "ssid_changed=%d passphrase_changed=%d\n",
                config->vap_name, role, current->u.bss_info.ssid, names[role],
                ssid_changed, pass_changed);
            if (!ssid_changed && !pass_changed) {
                continue;
            }
            if (count >= MAX_VAP) {
                wifi_util_error_print(WIFI_CTRL, "%s: too many VAPs to reconcile\n", __func__);
                result = RETURN_ERR;
                goto done;
            }
            snprintf(config->u.bss_info.ssid, sizeof(config->u.bss_info.ssid), "%s", names[role]);
            if (has_passphrase[role]) {
                snprintf(config->u.bss_info.security.u.key.key,
                    sizeof(config->u.bss_info.security.u.key.key), "%s", passphrases[role]);
            }
            snprintf(vap_names_storage[count], sizeof(vap_names_storage[count]), "%s",
                config->vap_name);
            vap_names[count] = vap_names_storage[count];
            count++;
        }
    }
    if (missing) {
        wifi_util_error_print(WIFI_CTRL,
            "%s: missing required UWM SSID roles; skipping apply and retrying\n",
            __func__);
        result = RETURN_ERR;
    } else if (count != 0) {
        wifi_util_info_print(WIFI_CTRL, "USB_TETHER: applying %u changed VAPs\n", count);
        result = webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, count);
        wifi_util_info_print(WIFI_CTRL, "USB_TETHER: VAP apply returned %d\n", result);
    } else {
        wifi_util_info_print(WIFI_CTRL, "USB_TETHER: no changed VAPs selected\n");
    }
done:
    memset(passphrases, 0, sizeof(passphrases));
    free(data);
    if (invalid && result == RETURN_OK) {
        result = RETURN_ERR;
    }
    wifi_util_info_print(WIFI_CTRL,
        "USB_TETHER: reconciliation complete missing_roles=%d result=%d\n",
        missing, missing ? RETURN_ERR : result);
    return missing ? RETURN_ERR : result;
}

struct ow_conf_vif_config_cb_arg
{
    rdk_wifi_vap_info_t *rdk_vap_info;
    wifi_vap_info_t *vap_info;
};

void print_wifi_hal_radio_data(wifi_dbg_type_t log_file_type, char *prefix, unsigned int radio_index, wifi_radio_operationParam_t *radio_config)
{
    wifi_util_info_print(log_file_type, "%s:%d: [%s] Wifi_Radio[%d]_Config data: enable = %d\n band = %d\n autoChannelEnabled = %d\n channel = %d\n numSecondaryChannels = %d\n channelSecondary = %s\n channelWidth = %d\n variant = %d\n csa_beacon_count = %d\n countryCode = %d\n DCSEnabled = %d\n dtimPeriod = %d\n beaconInterval = %d\n operatingClass = %d\n basicDataTransmitRates = %d\n operationalDataTransmitRates = %d\n fragmentationThreshold = %d\n guardInterval = %d\n transmitPower = %d\n rtsThreshold = %d\n factoryResetSsid = %d\n radioStatsMeasuringRate = %d\n radioStatsMeasuringInterval = %d\n ctsProtection = %d\n obssCoex = %d\n stbcEnable = %d\n greenFieldEnable = %d\n userControl = %d\n adminControl = %d\n chanUtilThreshold = %d\n chanUtilSelfHealEnable = %d\n EcoPowerDown = %d DFSTimer:%d \r\n", __func__, __LINE__, prefix, radio_index, radio_config->enable, radio_config->band, radio_config->autoChannelEnabled, radio_config->channel, radio_config->numSecondaryChannels, (char *)radio_config->channelSecondary, radio_config->channelWidth, radio_config->variant, radio_config->csa_beacon_count, radio_config->countryCode, radio_config->DCSEnabled, radio_config->dtimPeriod, radio_config->beaconInterval, radio_config->operatingClass, radio_config->basicDataTransmitRates, radio_config->operationalDataTransmitRates, radio_config->fragmentationThreshold, radio_config->guardInterval, radio_config->transmitPower, radio_config->rtsThreshold, radio_config->factoryResetSsid, radio_config->radioStatsMeasuringRate, radio_config->radioStatsMeasuringInterval, radio_config->ctsProtection, radio_config->obssCoex, radio_config->stbcEnable, radio_config->greenFieldEnable, radio_config->userControl, radio_config->adminControl, radio_config->chanUtilThreshold, radio_config->chanUtilSelfHealEnable, radio_config->EcoPowerDown, radio_config->DFSTimer);
}

void print_wifi_hal_bss_vap_data(wifi_dbg_type_t log_file_type, char *prefix,
    unsigned int vap_index, wifi_vap_info_t *l_vap_info, rdk_wifi_vap_info_t *l_rdk_vap_info)
{
    wifi_front_haul_bss_t    *l_bss_info = &l_vap_info->u.bss_info;
    wifi_back_haul_sta_t     *l_sta_info = &l_vap_info->u.sta_info;
    char mac_str[32] = {0};
    char l_bssid_str[32] = {0};

    if (isVapSTAMesh(vap_index)) {
        to_mac_str(l_sta_info->bssid, l_bssid_str);
        to_mac_str(l_sta_info->mac, mac_str);
        wifi_util_info_print(log_file_type,
            "%s:%d: [%s] Mesh VAP Config Data:\n radioindex=%d\n vap_name=%s\n vap_index=%d\n "
            "ssid=%s\n repurposed_ssid=%s\n repurposed_bridge=%s\n bssid=%s\n ignite_enabled=%d\n enabled=%d\n conn_status=%d\n scan_period=%d\n scan_channel=%d\n "
            "scan_band=%d\n mac=%s\n exists=%d\n",
            __func__, __LINE__, prefix, l_vap_info->radio_index, l_vap_info->vap_name,
            l_vap_info->vap_index, l_sta_info->ssid, l_sta_info->repurposed_ssid, l_vap_info->repurposed_bridge_name, l_bssid_str,  l_sta_info->ignite_enabled, l_sta_info->enabled,
            l_sta_info->conn_status, l_sta_info->scan_params.period,
            l_sta_info->scan_params.channel.channel, l_sta_info->scan_params.channel.band, mac_str,
            l_rdk_vap_info->exists);
    } else {
        to_mac_str(l_bss_info->bssid, l_bssid_str);
        wifi_util_info_print(log_file_type,
            "%s:%d: [%s] VAP Config Data:\n radioindex=%d\n vap_name=%s\n vap_index=%d\n ssid=%s\n "
            "enabled=%d\n ssid_advertisement_enable=%d\n isolation_enabled=%d\n "
            "mgmt_power_control=%d\n bss_max_sta=%d\n bss_transition_activated=%d\n "
            "nbr_report_activated=%d\n rapid_connect_enabled=%d\n rapid_connect_threshold=%d\n "
            "vap_stats_enable=%d\n mac_filter_enabled=%d\n mac_filter_mode=%d\n wmm_enabled=%d\n "
            "uapsd_enabled=%d\n beacon_rate=%d\n bridge_name=%s\n mac=%s\n wmm_noack=%d\n "
            "wep_key_length=%d\n bss_hotspot=%d\n wps_push_button=%d\n beacon_rate_ctl=%s\n "
            "network_initiated_greylist=%d\n mcast2ucast=%d\n exists=%d\n "
            "hostap_mgt_frame_ctrl=%d\n interop_ctrl =%d\n mbo_enabled=%d\n inum_sta=%d\n",
            __func__, __LINE__, prefix, l_vap_info->radio_index, l_vap_info->vap_name,
            l_vap_info->vap_index, l_bss_info->ssid, l_bss_info->enabled, l_bss_info->showSsid,
            l_bss_info->isolation, l_bss_info->mgmtPowerControl, l_bss_info->bssMaxSta,
            l_bss_info->bssTransitionActivated, l_bss_info->nbrReportActivated,
            l_bss_info->rapidReconnectEnable, l_bss_info->rapidReconnThreshold,
            l_bss_info->vapStatsEnable, l_bss_info->mac_filter_enable, l_bss_info->mac_filter_mode,
            l_bss_info->wmm_enabled, l_bss_info->UAPSDEnabled, l_bss_info->beaconRate,
            l_vap_info->bridge_name, l_bssid_str, l_bss_info->wmmNoAck, l_bss_info->wepKeyLength,
            l_bss_info->bssHotspot, l_bss_info->wpsPushButton, l_bss_info->beaconRateCtl,
            l_bss_info->network_initiated_greylist, l_bss_info->mcast2ucast, l_rdk_vap_info->exists,
            l_bss_info->hostap_mgt_frame_ctrl, l_bss_info->interop_ctrl, l_bss_info->mbo_enabled, l_bss_info->inum_sta);
    }
}

void print_wifi_hal_vap_security_param(wifi_dbg_type_t log_file_type, char *prefix, unsigned int vap_index, wifi_vap_security_t *l_security)
{
    char   address[64] = {0};

    wifi_util_info_print(log_file_type,"%s:%d: [%s] Wifi_Security_Config table vap_index=%d\n Sec_mode=%d\n enc_mode=%d\n mfg_config=%d\n rekey_interval=%d\n strict_rekey=%d\n eapol_key_timeout=%d\n eapol_key_retries=%d\n eap_identity_req_timeout=%d\n eap_identity_req_retries=%d\n eap_req_timeout=%d\n eap_req_retries=%d\n disable_pmksa_caching = %d\n wpa3_transition_disable=%d\r\n", __func__, __LINE__, prefix, vap_index, l_security->mode,l_security->encr,l_security->mfp,l_security->rekey_interval,l_security->strict_rekey,l_security->eapol_key_timeout,l_security->eapol_key_retries,l_security->eap_identity_req_timeout,l_security->eap_identity_req_retries,l_security->eap_req_timeout,l_security->eap_req_retries,l_security->disable_pmksa_caching,l_security->wpa3_transition_disable);

    if ( security_mode_support_radius(l_security->mode) ) {
        getIpStringFromAdrress(address, &l_security->u.radius.dasip);
        wifi_util_info_print(log_file_type,"%s:%d: [%s] Wifi_Security_Config table radius server ip=%s\n port=%d\n Secondary radius server ip=%s\n port=%d\n max_auth_attempts=%d\n blacklist_table_timeout=%d\n identity_req_retry_interval=%d\n server_retries=%d\n das_ip=%s\n das_port=%d\r\n",__func__, __LINE__, prefix, l_security->u.radius.ip,l_security->u.radius.port,l_security->u.radius.s_ip,l_security->u.radius.s_port,l_security->u.radius.max_auth_attempts,l_security->u.radius.blacklist_table_timeout,l_security->u.radius.identity_req_retry_interval,l_security->u.radius.server_retries,address,l_security->u.radius.dasport);
    } else {
        wifi_util_info_print(log_file_type,"%s:%d: [%s] Wifi_Security_Config table sec type=%d\r\n",__func__, __LINE__, prefix, l_security->u.key.type);
    }

    if (isVapSTAMesh(vap_index)) {
        wifi_util_info_print(log_file_type,"%s:%d: [%s] Ignite_Wifi_Security_Config eap=%d\n phase2=%d\n Mode=%d\r\n", __func__, __LINE__, prefix, l_security->repurposed_radius.eap_type, l_security->repurposed_radius.phase2, l_security->repurposed_mode);
    }
}

void print_wifi_hal_vap_wps_data(wifi_dbg_type_t log_file_type, char *prefix, unsigned int vap_index, wifi_wps_t *l_wifi_wps)
{
#ifdef FEATURE_SUPPORT_WPS
    wifi_util_info_print(log_file_type,"%s:%d: [%s] Wifi_wps_Config vap_index=%d\n enable:%d\n methods:%d\r\n", __func__, __LINE__, prefix, vap_index, l_wifi_wps->enable, l_wifi_wps->methods);
#endif
}

#define WEBCONFIG_DML_SUBDOC_STATES                         \
    (ctrl_webconfig_state_vap_all_cfg_rsp_pending |         \
        ctrl_webconfig_state_macfilter_cfg_rsp_pending |    \
        ctrl_webconfig_state_factoryreset_cfg_rsp_pending | \
        ctrl_webconfig_state_sta_conn_status_rsp_pending |  \
        ctrl_webconfig_state_vap_mesh_sta_cfg_rsp_pending)

int webconfig_blaster_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();

    if ((mgr == NULL) || (data == NULL)) {
        wifi_util_error_print(WIFI_CTRL,"%s %d Mgr or Data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    mgr->blaster_config_global = data->blaster;

    /* If Device operating in POD mode, Send the blaster status as new to the cloud */
    if (ctrl->network_mode == rdk_dev_mode_type_ext ||
        ctrl->network_mode == rdk_dev_mode_type_em_node) {
        wifi_util_info_print(WIFI_CTRL, "%s %d POD MOde Activated. Sending Blaster status to cloud\n", __func__, __LINE__);
        mgr->ctrl.webconfig_state |= ctrl_webconfig_state_blaster_cfg_init_rsp_pending;
        webconfig_send_blaster_status(ctrl);
    } else if (ctrl->network_mode == rdk_dev_mode_type_gw ||
        ctrl->network_mode == rdk_dev_mode_type_em_colocated_node) {
        wifi_util_info_print(WIFI_CTRL, "GW doesnot dependant on MQTT topic\n");
    }

    return RETURN_OK;
}

void webconfig_init_subdoc_data(webconfig_subdoc_data_t *data)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();

    memset(data, 0, sizeof(webconfig_subdoc_data_t));
    memcpy((unsigned char *)&data->u.decoded.radios, (unsigned char *)&mgr->radio_config, getNumberRadios()*sizeof(rdk_wifi_radio_t));
    memcpy((unsigned char *)&data->u.decoded.config, (unsigned char *)&mgr->global_config, sizeof(wifi_global_config_t));
    memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap, sizeof(wifi_hal_capability_t));
    data->u.decoded.num_radios = getNumberRadios();
    data->u.decoded.repurposed_vap_wpa2 = repurposed_vap_wpa2_get();
}

int update_vap_params_to_hal_and_db(wifi_vap_info_t *vap, bool enable_or_disable) {
    if (!vap) {
        return RETURN_ERR;
    }
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_vap_info_map_t *tmp_vap_map = NULL;
    int ret = RETURN_OK;

    rdk_wifi_vap_info_t *rdk_vap_info = get_wifidb_rdk_vap_info(vap->vap_index);
    if (!rdk_vap_info) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to get rdk vap info for index %d\n",
                              __func__, __LINE__, vap->vap_index);
        return RETURN_ERR;
    }

    tmp_vap_map = (wifi_vap_info_map_t *)malloc(sizeof(wifi_vap_info_map_t));
    if (!tmp_vap_map) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Memory allocation failure for tmp_vap_map\n",
                              __func__, __LINE__);
        return RETURN_ERR;
    }

    memset((unsigned char *)tmp_vap_map, 0, sizeof(wifi_vap_info_map_t));
    tmp_vap_map->num_vaps = 1;
    memcpy(&tmp_vap_map->vap_array[0], vap, sizeof(wifi_vap_info_t));

    tmp_vap_map->vap_array[0].u.bss_info.enabled = enable_or_disable;
    vap_svc_t *svc = get_svc_by_name(ctrl, vap->vap_name);
    if (!svc) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: Service not found for vap_name %s\n", __func__, __LINE__, vap->vap_name);
        ret = RETURN_ERR;
        goto free_data;
    }

    if (svc->update_fn(svc, vap->radio_index, tmp_vap_map, rdk_vap_info) == RETURN_OK) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d VAP Update done for Lnf VAP %s\n", __func__, __LINE__, vap->vap_name);
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d VAP Update failed for Lnf VAP %s\n", __func__, __LINE__, vap->vap_name);
        ret = RETURN_ERR;
    }

free_data:
    if (tmp_vap_map) {
        free(tmp_vap_map);
        tmp_vap_map = NULL;
    }

    return ret;
}

int webconfig_send_wifi_config_status(wifi_ctrl_t *ctrl)
{
    webconfig_subdoc_data_t *data = NULL;
    wifi_mgr_t *mgr = get_wifimgr_obj();

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d:Failed to allocate memory\n", __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    memset(data, 0, sizeof(webconfig_subdoc_data_t));
    memcpy((unsigned char *)&data->u.decoded.config, (unsigned char *)&mgr->global_config, sizeof(wifi_global_config_t));
    memcpy((unsigned char *)&data->u.decoded.hal_cap, (unsigned char *)&mgr->hal_cap, sizeof(wifi_hal_capability_t));

    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_wifi_config) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return RETURN_OK;
}

int webconfig_send_radio_subdoc_status(wifi_ctrl_t *ctrl, webconfig_subdoc_type_t type)
{
    webconfig_subdoc_data_t *data = NULL;

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d:Failed to allocate memory\n", __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_init_subdoc_data(data);

    if (webconfig_encode(&ctrl->webconfig, data, type) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return RETURN_OK;
}

int webconfig_send_vap_subdoc_status(wifi_ctrl_t *ctrl, webconfig_subdoc_type_t type)
{
    webconfig_subdoc_data_t *data = NULL;

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d:Failed to allocate memory\n",__FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_init_subdoc_data(data);

    if (webconfig_encode(&ctrl->webconfig, data, type) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return RETURN_OK;
}

int webconfig_send_dml_subdoc_status(wifi_ctrl_t *ctrl)
{
    webconfig_subdoc_data_t *data = NULL;

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d:Failed to allocate memory\n",__FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_init_subdoc_data(data);
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_dml) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return RETURN_OK;
}

int  webconfig_free_vap_object_diff_assoc_client_entries(webconfig_subdoc_data_t *data)
{
    unsigned int i=0, j=0;
    rdk_wifi_radio_t *radio;
    rdk_wifi_vap_info_t *rdk_vap_info, *tmp_rdk_vap_info;
    webconfig_subdoc_decoded_data_t *decoded_params;
    assoc_dev_data_t *assoc_dev_data, *temp_assoc_dev_data;
    mac_addr_str_t mac_str;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    for (i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        for (j = 0; j < radio->vaps.num_vaps; j++) {
            rdk_vap_info = &decoded_params->radios[i].vaps.rdk_vap_array[j];
            if (rdk_vap_info == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: rdk_vap_info is null", __func__, __LINE__);
                return RETURN_ERR;
            }
            pthread_mutex_lock(rdk_vap_info->associated_devices_lock);
            if (rdk_vap_info->associated_devices_diff_map != NULL) {
                assoc_dev_data = hash_map_get_first(rdk_vap_info->associated_devices_diff_map);
                while(assoc_dev_data != NULL) {
                    to_mac_str(assoc_dev_data->dev_stats.cli_MACAddress, mac_str);
                    assoc_dev_data = hash_map_get_next(rdk_vap_info->associated_devices_diff_map, assoc_dev_data);
                    temp_assoc_dev_data = hash_map_remove(rdk_vap_info->associated_devices_diff_map, mac_str);
                    if (temp_assoc_dev_data != NULL) {
                        free(temp_assoc_dev_data);
                    }
                }
                hash_map_destroy(rdk_vap_info->associated_devices_diff_map);
                rdk_vap_info->associated_devices_diff_map =  NULL;
            }
            //Clearing the global memory
            tmp_rdk_vap_info = get_wifidb_rdk_vap_info(decoded_params->radios[i].vaps.rdk_vap_array[j].vap_index);
            if (tmp_rdk_vap_info == NULL) {
                pthread_mutex_unlock(rdk_vap_info->associated_devices_lock);
                wifi_util_error_print(WIFI_CTRL,"%s:%d NULL rdk_vap_info pointer\n", __func__, __LINE__);
                return RETURN_ERR;
            }
            tmp_rdk_vap_info->associated_devices_diff_map = NULL;
            pthread_mutex_unlock(rdk_vap_info->associated_devices_lock);
        }
    }
    return RETURN_OK;
}

int webconfig_send_associate_status(wifi_ctrl_t *ctrl)
{
    webconfig_subdoc_data_t *data = NULL;

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory for webconfig_subdoc_data_t\n",
                __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_init_subdoc_data(data);
    data->u.decoded.assoclist_notifier_type = assoclist_notifier_diff;
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_associated_clients) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }
    webconfig_free_vap_object_diff_assoc_client_entries(data);
    webconfig_data_free(data);

    free(data);
    data = NULL;
    return RETURN_OK;
}

int webconfig_send_full_associate_status(wifi_ctrl_t *ctrl)
{
    webconfig_subdoc_data_t *data = NULL;

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory for webconfig_subdoc_data_t\n",
                __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_init_subdoc_data(data);
    data->u.decoded.assoclist_notifier_type = assoclist_notifier_full;
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_associated_clients) !=
        webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__,
            __LINE__);
    }
    webconfig_data_free(data);

    free(data);
    data = NULL;
    return RETURN_OK;
}

/* This function is responsible for encoding the data and trigger bus call */
int webconfig_send_blaster_status(wifi_ctrl_t *ctrl)
{
    webconfig_subdoc_data_t *data = NULL;
    wifi_mgr_t *mgr = get_wifimgr_obj();

    if ((mgr == NULL) || (ctrl == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Mgr or ctrl is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory for webconfig_subdoc_data_t\n",
                __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    memset(data, 0, sizeof(webconfig_subdoc_data_t));
    memcpy((unsigned char *)&data->u.decoded.blaster, (unsigned char *)&mgr->blaster_config_global, sizeof(active_msmt_t));

    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_blaster) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return RETURN_OK;
}

int webconfig_send_steering_clients_status(wifi_ctrl_t *ctrl)
{
    webconfig_subdoc_data_t *data = NULL;

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory for webconfig_subdoc_data_t\n",
                __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_init_subdoc_data(data);

    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_steering_clients) != webconfig_error_none) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return RETURN_OK;
}

int webconfig_send_multivap_subdoc_status(wifi_ctrl_t *ctrl, webconfig_subdoc_type_t type)
{
    webconfig_subdoc_data_t *data = NULL;

    data = malloc(sizeof(webconfig_subdoc_data_t));
    if (!data) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to allocate memory for webconfig_subdoc_data_t\n",
                __FUNCTION__, __LINE__);
        return RETURN_ERR;
    }

    webconfig_init_subdoc_data(data);

    if (webconfig_encode(&ctrl->webconfig, data, type) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed webconfig_encode\n", __FUNCTION__, __LINE__);
    }

    webconfig_data_free(data);
    free(data);
    data = NULL;
    return RETURN_OK;
}

int webconfig_analyze_pending_states(wifi_ctrl_t *ctrl)
{
    static int pending_state = ctrl_webconfig_state_max;
    webconfig_subdoc_type_t type = webconfig_subdoc_type_unknown;
    int radio_index = -1;
    int state;

    wifi_mgr_t *mgr = get_wifimgr_obj();
    if ((ctrl->webconfig_state & CTRL_WEBCONFIG_STATE_MASK) == 0) {
        return RETURN_OK;
    }

    do {
        pending_state <<= 1;
        if (pending_state >= ctrl_webconfig_state_max) {
            pending_state = 0x0001;
        }
    } while ((ctrl->webconfig_state & pending_state) == 0);

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d - pending subdoc status:0x%x pending_state:0x%x\r\n", __func__,
                                                        __LINE__, ctrl->webconfig_state, pending_state);
    // this may move to scheduler task
    switch ((ctrl->webconfig_state & pending_state)) {
        case ctrl_webconfig_state_radio_cfg_rsp_pending:
            if (check_wifi_radio_sched_timeout_active_status(ctrl) == false &&
                check_wifi_csa_sched_timeout_active_status(ctrl) == false) {
                type = webconfig_subdoc_type_radio;
                webconfig_send_radio_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_vap_private_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapPrivate) == false) {
                type = webconfig_subdoc_type_private;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_vap_home_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapXhs) == false) {
                type = webconfig_subdoc_type_home;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_vap_xfinity_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapHotspot) == false) {
                type = webconfig_subdoc_type_xfinity;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_vap_lnf_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapLnf) == false) {
                type = webconfig_subdoc_type_lnf;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_vap_mesh_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapMesh) == false) {
                type = webconfig_subdoc_type_mesh;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
        break;
        case ctrl_webconfig_state_sta_conn_status_rsp_pending:
            type = webconfig_subdoc_type_dml;
            webconfig_send_vap_subdoc_status(ctrl, type);
        break;
        case ctrl_webconfig_state_vap_mesh_sta_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapSTAMesh) == false) {
                type = webconfig_subdoc_type_dml;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
        break;
        case ctrl_webconfig_state_vap_mesh_backhaul_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapMeshBackhaul) == false) {
                type = webconfig_subdoc_type_mesh_backhaul;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
        break;
        case ctrl_webconfig_state_vap_mesh_backhaul_sta_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapSTAMesh) == false) {
                type = webconfig_subdoc_type_mesh_backhaul_sta;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
        break;
        case ctrl_webconfig_state_macfilter_cfg_rsp_pending:
            type = webconfig_subdoc_type_mac_filter;
            webconfig_send_vap_subdoc_status(ctrl, webconfig_subdoc_type_mac_filter);
        break;
        case ctrl_webconfig_state_vap_all_cfg_rsp_pending:
            type = webconfig_subdoc_type_dml;
            webconfig_send_dml_subdoc_status(ctrl);
            break;
        case ctrl_webconfig_state_factoryreset_cfg_rsp_pending:
            type = webconfig_subdoc_type_dml;
            webconfig_send_dml_subdoc_status(ctrl);
        break;
        case ctrl_webconfig_state_wifi_config_cfg_rsp_pending:
            type = webconfig_subdoc_type_wifi_config;
            webconfig_send_wifi_config_status(ctrl);
            break;
        case ctrl_webconfig_state_associated_clients_cfg_rsp_pending:
            type = webconfig_subdoc_type_associated_clients;
            webconfig_send_associate_status(ctrl);
            break;

        case ctrl_webconfig_state_associated_clients_full_cfg_rsp_pending:
            type = webconfig_subdoc_type_associated_clients;
            webconfig_send_full_associate_status(ctrl);
            break;

        case ctrl_webconfig_state_blaster_cfg_complete_rsp_pending:
                /* Once the blaster triggered successfully, update the status as completed and pass it to OVSM */
                type = webconfig_subdoc_type_blaster;
                mgr->blaster_config_global.Status = blaster_state_completed;
                webconfig_send_blaster_status(ctrl);
            break;
        case ctrl_webconfig_state_steering_clients_rsp_pending:
            type = webconfig_subdoc_type_steering_clients;
            webconfig_send_steering_clients_status(ctrl);
            break;
        case ctrl_webconfig_state_trigger_dml_thread_data_update_pending:
            type = webconfig_subdoc_type_dml;
            webconfig_send_dml_subdoc_status(ctrl);
            break;
        case ctrl_webconfig_state_vap_24G_cfg_rsp_pending:
            if (check_wifi_multivap_sched_timeout_active_status(ctrl, 0) == false) {
                type = webconfig_subdoc_type_vap_24G;
                webconfig_send_multivap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_vap_5G_cfg_rsp_pending:
            if (check_wifi_multivap_sched_timeout_active_status(ctrl, 1) == false) {
                type = webconfig_subdoc_type_vap_5G;
                webconfig_send_multivap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_vap_6G_cfg_rsp_pending:
            if (check_wifi_multivap_sched_timeout_active_status(ctrl, 2) == false) {
                type = webconfig_subdoc_type_vap_6G;
                webconfig_send_multivap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_cac_cfg_rsp_pending:
            if (check_wifi_vap_sched_timeout_active_status(ctrl, isVapHotspot) == false) {
                type = webconfig_subdoc_type_cac;
                webconfig_send_vap_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;
        case ctrl_webconfig_state_radio_24G_rsp_pending:
        case ctrl_webconfig_state_radio_5G_rsp_pending:
        case ctrl_webconfig_state_radio_6G_rsp_pending:
            state = (ctrl->webconfig_state & pending_state);
            if (state == ctrl_webconfig_state_radio_24G_rsp_pending) {
                radio_index = 0;
                type = webconfig_subdoc_type_radio_24G;
            } else if (state == ctrl_webconfig_state_radio_5G_rsp_pending) {
                radio_index = 1;
                type = webconfig_subdoc_type_radio_5G;
            } else {
                radio_index = 2;
                type = webconfig_subdoc_type_radio_6G;
            }
            if (check_wifi_radio_sched_timeout_active_status_of_radio_index(ctrl, radio_index) ==
                    false &&
                check_wifi_csa_sched_timeout_active_status_of_radio_index(ctrl, radio_index) ==
                    false) {
                webconfig_send_radio_subdoc_status(ctrl, type);
            } else {
                return RETURN_OK;
            }
            break;

        default:
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d - default pending subdoc status:0x%x\r\n", __func__, __LINE__, (ctrl->webconfig_state & CTRL_WEBCONFIG_STATE_MASK));
            break;
    }
    apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_webconfig, wifi_event_webconfig_set_status, &type);
    return RETURN_OK;
}

static bool is_preassoc_cac_config_changed(wifi_vap_info_t *old, wifi_vap_info_t *new)
{
    if ((IS_STR_CHANGED(old->u.bss_info.preassoc.rssi_up_threshold, new->u.bss_info.preassoc.rssi_up_threshold, sizeof(old->u.bss_info.preassoc.rssi_up_threshold)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.snr_threshold, new->u.bss_info.preassoc.snr_threshold, sizeof(old->u.bss_info.preassoc.snr_threshold)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.cu_threshold, new->u.bss_info.preassoc.cu_threshold, sizeof(old->u.bss_info.preassoc.cu_threshold)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.basic_data_transmit_rates, new->u.bss_info.preassoc.basic_data_transmit_rates, sizeof(old->u.bss_info.preassoc.basic_data_transmit_rates)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.operational_data_transmit_rates, new->u.bss_info.preassoc.operational_data_transmit_rates, sizeof(old->u.bss_info.preassoc.operational_data_transmit_rates)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.supported_data_transmit_rates, new->u.bss_info.preassoc.supported_data_transmit_rates, sizeof(old->u.bss_info.preassoc.supported_data_transmit_rates)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.minimum_advertised_mcs, new->u.bss_info.preassoc.minimum_advertised_mcs, sizeof(old->u.bss_info.preassoc.minimum_advertised_mcs)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.sixGOpInfoMinRate, new->u.bss_info.preassoc.sixGOpInfoMinRate, sizeof(old->u.bss_info.preassoc.sixGOpInfoMinRate)))
        || (IS_CHANGED(old->u.bss_info.preassoc.time_ms, new->u.bss_info.preassoc.time_ms))
        || (IS_CHANGED(old->u.bss_info.preassoc.min_num_mgmt_frames, new->u.bss_info.preassoc.min_num_mgmt_frames))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.tcm_exp_weightage, new->u.bss_info.preassoc.tcm_exp_weightage, sizeof(old->u.bss_info.preassoc.tcm_exp_weightage)))
        || (IS_STR_CHANGED(old->u.bss_info.preassoc.tcm_gradient_threshold, new->u.bss_info.preassoc.tcm_gradient_threshold, sizeof(old->u.bss_info.preassoc.tcm_gradient_threshold)))) {
        return true;
    } else {
        return false;
    }
}

static bool is_postassoc_cac_config_changed(wifi_vap_info_t *old, wifi_vap_info_t *new)
{
    if ((IS_STR_CHANGED(old->u.bss_info.postassoc.rssi_up_threshold, new->u.bss_info.postassoc.rssi_up_threshold, sizeof(old->u.bss_info.postassoc.rssi_up_threshold)))
        || (IS_STR_CHANGED(old->u.bss_info.postassoc.sampling_interval, new->u.bss_info.postassoc.sampling_interval, sizeof(old->u.bss_info.postassoc.sampling_interval)))
        || (IS_STR_CHANGED(old->u.bss_info.postassoc.snr_threshold, new->u.bss_info.postassoc.snr_threshold, sizeof(old->u.bss_info.postassoc.snr_threshold)))
        || (IS_STR_CHANGED(old->u.bss_info.postassoc.sampling_count, new->u.bss_info.postassoc.sampling_count, sizeof(old->u.bss_info.postassoc.sampling_count)))
        || (IS_STR_CHANGED(old->u.bss_info.postassoc.cu_threshold, new->u.bss_info.postassoc.cu_threshold, sizeof(old->u.bss_info.postassoc.cu_threshold)))) {
        return true;
    } else {
        return false;
    }
}


void vap_param_config_changed_event_logging(wifi_vap_info_t *old, wifi_vap_info_t *new,char name[16],wifi_radio_operationParam_t *radio)
{
    if (radio->enable) {
        OneWifiEventTrace(("RDK_LOG_NOTICE,  WiFi radio %s is set to UP\n",name));
        if (new->u.bss_info.enabled) {
            if (IS_CHANGED(old->u.bss_info.enabled, new->u.bss_info.enabled)) {
                OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi VAP Changed to UP\n"));
            }
            if (IS_STR_CHANGED(old->u.bss_info.ssid, new->u.bss_info.ssid,sizeof(old->u.bss_info.ssid))) {
                OneWifiEventTrace(("RDK_LOG_NOTICE, SSID Changed \n"));
            }
            if (IS_STR_CHANGED(old->u.bss_info.security.u.key.key, new->u.bss_info.security.u.key.key,sizeof(old->u.bss_info.security.u.key.key))) {
                OneWifiEventTrace(("RDK_LOG_NOTICE, KeyPassphrase Changed \n "));
            }
            if (IS_CHANGED(old->u.bss_info.security.mode, new->u.bss_info.security.mode)) {
                switch (new->u.bss_info.security.mode) {
                    case wifi_security_mode_none:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode None is enabled\n"));
                        break;
                    case wifi_security_mode_wep_64:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WEP-64 is enabled\n"));
                        break;
                    case wifi_security_mode_wep_128:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WEP-128 is enabled\n"));
                        break;
                    case wifi_security_mode_wpa_personal:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA-Personal is enabled\n"));
                        break;
                    case wifi_security_mode_wpa2_personal:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA2-Personal is enabled\n"));
                        break;
                    case wifi_security_mode_wpa_wpa2_personal:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA-WPA2-Personal is enabled\n"));
                        break;
                    case wifi_security_mode_wpa_enterprise:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA-Enterprise is enabled\n"));
                        break;
                    case wifi_security_mode_wpa2_enterprise:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA2-Enterprise is enabled\n"));
                        break;
                    case wifi_security_mode_wpa_wpa2_enterprise:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA-WPA2-Enterprise is enabled\n"));
                        break;
                    case wifi_security_mode_wpa3_personal:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA3-Personal is enabled\n"));
                        break;
                    case wifi_security_mode_wpa3_transition:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA3-Transition is enabled\n"));
                        break;
                    case wifi_security_mode_wpa3_enterprise:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode WPA3-Enterprise is enabled\n"));
                        break;
                    case wifi_security_mode_enhanced_open:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi security mode Open is enabled\n"));
                        break;
                    default:
                        OneWifiEventTrace(("RDK_LOG_NOTICE, Incorrect Wifi Security mode %d is enabled.\n",new->u.bss_info.security.mode));
                        break;
                }
            }
        } else {
              OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi VAP is set to down\n"));
        }
    } else {
          OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi radio %s is set to DOWN\n",name));
    }
    return;
}

static void webconfig_send_sta_bssid_change_event(wifi_ctrl_t *ctrl, wifi_vap_info_t *old,
    wifi_vap_info_t *new)
{
    vap_svc_t *ext_svc;
    char old_bssid_str[32], new_bssid_str[32];

    if (ctrl->network_mode != rdk_dev_mode_type_ext ||
            !isVapSTAMesh(new->vap_index) ||
            memcmp(old->u.sta_info.bssid, new->u.sta_info.bssid, sizeof(bssid_t)) == 0) {
        return;
    }

    uint8_mac_to_string_mac(old->u.sta_info.bssid, old_bssid_str);
    uint8_mac_to_string_mac(new->u.sta_info.bssid, new_bssid_str);
    wifi_util_info_print(WIFI_WEBCONFIG, "%s:%d: mesh sta bssid changed %s -> %s\n", __func__,
        __LINE__, old_bssid_str, new_bssid_str);

    ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
    if (ext_svc == NULL) {
        return;
    }

    ext_svc->event_fn(ext_svc, wifi_event_type_webconfig, wifi_event_webconfig_set_data_sta_bssid,
        vap_svc_event_none, new);
}

static void webconfig_send_wps_change_event(int tgt_vap_index, wifi_vap_info_t *vap_info_old,
    wifi_vap_info_t *vap_info_new)
{
    if (!isVapPrivate(tgt_vap_index) ||
        !IS_CHANGED(vap_info_old->u.bss_info.wpsPushButton,
            vap_info_new->u.bss_info.wpsPushButton)) {

        return;
    }

    push_event_to_ctrl_queue(&tgt_vap_index, sizeof(tgt_vap_index), wifi_event_type_command,
        vap_info_new->u.bss_info.wpsPushButton ? wifi_event_type_command_wps :
                                                 wifi_event_type_command_wps_cancel,
        NULL);

    vap_info_new->u.bss_info.wpsPushButton = vap_info_old->u.bss_info.wpsPushButton;
}

//We need to know that config applied due to force apply
bool is_force_apply_true(rdk_wifi_vap_info_t *rdk_vap_info) {
    if (rdk_vap_info == NULL) {
        return false;
    }

    if (rdk_vap_info->force_apply == true) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: SubDoc Force Apply is True, clearing it\n", __func__, __LINE__);
        //before returning make it to false
        rdk_vap_info->force_apply = false;
        return true;
    }
    return false;
}

static bool is_repurposed_security_vap(unsigned int vap_index)
{
    wifi_radio_operationParam_t *radio_params;

    if ((vap_index >= MAX_VAP) || !isVapPrivate(vap_index)) {
        return false;
    }
    radio_params = (wifi_radio_operationParam_t *)get_wifidb_radio_map(
        getRadioIndexFromAp(vap_index));
    return (radio_params != NULL) && (radio_params->band != WIFI_FREQUENCY_6_BAND);
}

static void repurposed_security_convert(wifi_vap_security_t *sec)
{
    if (sec->mode != wifi_security_mode_wpa2_personal) {
        return;
    }
    sec->mode = wifi_security_mode_wpa3_transition;
    sec->wpa3_transition_disable = false;
    sec->mfp = wifi_mfp_cfg_optional;
    sec->u.key.type = wifi_security_key_type_psk_sae;
    apply_wpa3_transition_encr_policy(sec);
}

static void repurposed_security_mode_get(const wifi_vap_security_t *sec,
    repurposed_vap_security_mode_t *mode)
{
    mode->mode = sec->mode;
    mode->encr = sec->encr;
    mode->mfp = sec->mfp;
    mode->key_type = sec->u.key.type;
    mode->wpa3_transition_disable = sec->wpa3_transition_disable;
}

static void repurposed_security_mode_set(wifi_vap_security_t *sec,
    const repurposed_vap_security_mode_t *mode)
{
    sec->mode = mode->mode;
    sec->encr = mode->encr;
    sec->mfp = mode->mfp;
    sec->u.key.type = mode->key_type;
    sec->wpa3_transition_disable = mode->wpa3_transition_disable;
}

static bool is_repurposed_security_converted_vap(const wifi_ctrl_t *ctrl, unsigned int vap_index)
{
    return is_repurposed_security_vap(vap_index) &&
        (ctrl->repurposed_security_original[vap_index].mode == wifi_security_mode_wpa2_personal);
}

bool repurposed_vap_security_resolve(unsigned int vap_index, wifi_vap_security_t *sec,
    wifi_vap_security_t *original)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if (!ctrl->repurposed_security_converted || !is_repurposed_security_vap(vap_index)) {
        return false;
    }
    if (is_repurposed_security_converted_vap(ctrl, vap_index) &&
        (sec->mode == wifi_security_mode_wpa3_transition)) {
        repurposed_security_mode_set(sec, &ctrl->repurposed_security_original[vap_index]);
    }
    if (original != NULL) {
        memcpy(original, sec, sizeof(*original));
    }
    repurposed_security_convert(sec);
    return true;
}

void repurposed_vap_security_saved(unsigned int vap_index, const wifi_vap_security_t *original,
    const wifi_vap_security_t *applied)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_mgr_t *mgr = get_wifimgr_obj();
    wifi_vap_info_t *vap_info;

    if ((vap_index >= MAX_VAP) || ((vap_info = get_wifidb_vap_parameters(vap_index)) == NULL)) {
        return;
    }
    repurposed_security_mode_get(original, &ctrl->repurposed_security_original[vap_index]);
    pthread_mutex_lock(&mgr->data_cache_lock);
    memcpy(&vap_info->u.bss_info.security, applied, sizeof(vap_info->u.bss_info.security));
    pthread_mutex_unlock(&mgr->data_cache_lock);
}

void repurposed_vap_security_cache_convert(unsigned int vap_index, wifi_vap_security_t *sec)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if (ctrl->repurposed_security_converted && is_repurposed_security_vap(vap_index)) {
        repurposed_security_convert(sec);
    }
}

bool repurposed_vap_security_locked(unsigned int vap_index)
{
    return (getRepurposeTargetVapIndex() >= 0) &&
        get_wifi_db_rfc_parameters()->repurposed_vap_enable &&
        (isVapPrivate(vap_index) || isVapRepurposed(vap_index));
}

bool repurposed_vap_wpa2_get(void)
{
    wifi_security_modes_t mode = get_wifi_db_rfc_parameters()->repurposed_vap_security_mode;

#if defined(_WNXL11BWL_PRODUCT_REQ_)
    return mode != wifi_security_mode_wpa3_compatibility;
#else
    return mode == wifi_security_mode_wpa2_personal;
#endif
}

int repurposed_vap_security_mode_set(unsigned int vap_index, wifi_security_modes_t mode)
{
    bool wpa2 = (mode == wifi_security_mode_wpa2_personal);

    if (!isVapRepurposed(vap_index)) {
        return RETURN_ERR;
    }
    if (!wpa2 && (mode != wifi_security_mode_wpa3_compatibility)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d security mode %d refused: the "
            "repurposed vap runs WPA2-Personal or WPA3-Personal-Compatibility\n", __func__,
            __LINE__, vap_index, mode);
        return RETURN_ERR;
    }
    if (wpa2 == repurposed_vap_wpa2_get()) {
        return RETURN_OK;
    }
    if (push_event_to_ctrl_queue(&wpa2, sizeof(wpa2), wifi_event_type_webconfig,
            wifi_event_webconfig_repurposed_vap_security, NULL) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d security mode %d not queued\n",
            __func__, __LINE__, vap_index, mode);
        return RETURN_ERR;
    }
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: vap_index:%d security %s queued\n", __func__, __LINE__,
        vap_index, wpa2 ? "WPA2-Personal" : "WPA3-Personal-Compatibility");
    return RETURN_OK;
}

int webconfig_hal_vap_apply_by_name(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data, char **vap_names, unsigned int size)
{
    unsigned int i, j, k;
    int tgt_radio_idx, tgt_vap_index;
    rdk_wifi_radio_t *radio;
    wifi_vap_info_t *mgr_vap_info, *vap_info;
    vap_svc_t *svc;
    wifi_vap_info_map_t *mgr_vap_map, *p_tgt_vap_map = NULL;
    bool found_target = false;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    char update_status[128];
    public_vaps_data_t pub;
    rdk_wifi_vap_info_t *mgr_rdk_vap_info, *rdk_vap_info;
    rdk_wifi_vap_info_t tgt_rdk_vap_info;
    wifi_vap_security_t received_security;
    bool security_resolved, config_changed;
    int ret = 0;

    for (i = 0; i < size; i++) {

        if ((svc = get_svc_by_name(ctrl, vap_names[i])) == NULL) {
            continue;
        }

        if ((tgt_radio_idx = convert_vap_name_to_radio_array_index(&mgr->hal_cap.wifi_prop, vap_names[i])) == -1) {
            wifi_util_error_print(WIFI_MGR, "%s:%d: Could not find radio index for vap name:%s\n",
                        __func__, __LINE__, vap_names[i]);
            continue;
        }

        tgt_vap_index = convert_vap_name_to_index(&mgr->hal_cap.wifi_prop, vap_names[i]);
        if (tgt_vap_index == -1) {
            wifi_util_error_print(WIFI_MGR, "%s:%d: Could not find vap index for vap name:%s\n",
                        __func__, __LINE__, vap_names[i]);
            continue;
        }

        if (isVapRepurposed(tgt_vap_index)) {
            wifi_util_info_print(WIFI_MGR, "%s:%d: %s is repurposed, configuration rejected\n",
                __func__, __LINE__, vap_names[i]);
            continue;
        }

        for (j = 0; j < getNumberRadios(); j++) {
            radio = &mgr->radio_config[j];
            if (radio->vaps.radio_index == (unsigned int)tgt_radio_idx) {
                mgr_vap_map = &radio->vaps.vap_map;
                found_target = true;
                break;
            }
        }

        if (found_target == false) {
            wifi_util_error_print(WIFI_MGR,
                "%s:%d: Could not find tgt_radio_idx:%d for vap name:%s\n", __func__, __LINE__,
                tgt_radio_idx, vap_names[i]);
            continue;
        }

        found_target = false;

        for (j = 0; j < mgr_vap_map->num_vaps; j++) {
            if (mgr_vap_map->vap_array[j].vap_index == (unsigned int)tgt_vap_index) {
                mgr_vap_info = &mgr_vap_map->vap_array[j];
                mgr_rdk_vap_info = &radio->vaps.rdk_vap_array[j];
                found_target = true;
                break;
            }
        }

        if (found_target == false) {
            wifi_util_error_print(WIFI_MGR,
                "%s:%d: Could not find tgt_vap_index:%d for vap name:%s\n", __func__, __LINE__,
                tgt_vap_index, vap_names[i]);
            continue;
        }

        found_target = false;

        for (j = 0; j < getNumberRadios(); j++) {
            for (k = 0; k < getNumberVAPsPerRadio(j); k++) {
                if (strcmp(data->radios[j].vaps.vap_map.vap_array[k].vap_name, vap_names[i]) == 0) {
                    vap_info = &data->radios[j].vaps.vap_map.vap_array[k];
                    rdk_vap_info = &data->radios[j].vaps.rdk_vap_array[k];
                    found_target = true;
                    break;
                }
            }

            if (found_target == true) {
                break;
            }
        }

        if (found_target == false) {
            continue;
        }

        found_target = false;
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d: Found vap map source and target for vap name: %s\n", __func__, __LINE__, vap_info->vap_name);
        // STA BSSID change is handled by event to avoid disconnection.
        webconfig_send_sta_bssid_change_event(ctrl, mgr_vap_info, vap_info);

        // WPS change is handled by event to avoid extra wifi_hal_createVAP()
        webconfig_send_wps_change_event(tgt_vap_index, mgr_vap_info, vap_info);

        // Ignore exists flag change because STA interfaces always enabled in HAL. This allows to
        // avoid redundant reconfiguration with STA disconnection.
        // For pods, STA is just like any other AP interface, deletion is allowed.
        if (ctrl->network_mode == rdk_dev_mode_type_ext && isVapSTAMesh(tgt_vap_index)) {
            mgr_rdk_vap_info->exists = rdk_vap_info->exists;
        }

        wifi_util_dbg_print(WIFI_CTRL,"%s:%d: Comparing VAP [%s] with [%s]. \n",__func__, __LINE__,mgr_vap_info->vap_name,vap_info->vap_name);

        security_resolved = ctrl->repurposed_security_converted &&
            is_repurposed_security_vap(tgt_vap_index);
        if (security_resolved) {
            memcpy(&received_security, &vap_info->u.bss_info.security, sizeof(received_security));
            repurposed_vap_security_resolve(tgt_vap_index, &vap_info->u.bss_info.security, NULL);
        }
        config_changed = is_vap_param_config_changed(mgr_vap_info, vap_info, mgr_rdk_vap_info,
            rdk_vap_info, isVapSTAMesh(tgt_vap_index)) || is_force_apply_true(rdk_vap_info);
        if (security_resolved) {
            memcpy(&vap_info->u.bss_info.security, &received_security, sizeof(received_security));
        }

        if (config_changed) {
            // radio data changed apply
            wifi_util_info_print(WIFI_CTRL, "%s:%d: Change detected in received vap config, applying new configuration for vap: %s\n",
                                __func__, __LINE__, vap_names[i]);
            vap_param_config_changed_event_logging(mgr_vap_info,vap_info,radio->name,&radio->oper);
            print_wifi_hal_bss_vap_data(WIFI_WEBCONFIG, "Old", tgt_vap_index, mgr_vap_info,
                mgr_rdk_vap_info);
            print_wifi_hal_bss_vap_data(WIFI_WEBCONFIG, "New", tgt_vap_index, vap_info,
                rdk_vap_info);

            if (isVapSTAMesh(tgt_vap_index)) {
                // Avoid disabling ignite due to config push from ovsm
                wifi_util_dbg_print(WIFI_CTRL,
                    "%s:%d: RF-Status:%d New_ignite_config:%d Old_ignite_config:%d\n", __func__,
                    __LINE__, ctrl->rf_status_down, vap_info->u.sta_info.ignite_enabled,
                    mgr_vap_info->u.sta_info.ignite_enabled);
                if ((ctrl->rf_status_down == true) &&
                    (vap_info->u.sta_info.ignite_enabled == false) &&
                    (mgr_vap_info->u.sta_info.ignite_enabled == true)) {
                    wifi_util_info_print(WIFI_CTRL,
                        "%s:%d Ignite mode enabled. Skipping ignite configuration update\n",
                        __func__, __LINE__);
                    vap_info->u.sta_info.ignite_enabled = true;
                }

                if (memcmp(&mgr_vap_info->u.sta_info.security, &vap_info->u.sta_info.security,
                        sizeof(wifi_vap_security_t))) {
                    print_wifi_hal_vap_security_param(WIFI_WEBCONFIG, "Old", tgt_vap_index, &mgr_vap_info->u.sta_info.security);
                    print_wifi_hal_vap_security_param(WIFI_WEBCONFIG, "New", tgt_vap_index, &vap_info->u.sta_info.security);
                }
            } else {
                if (memcmp(&mgr_vap_info->u.bss_info.security, &vap_info->u.bss_info.security, sizeof(wifi_vap_security_t))) {
                    print_wifi_hal_vap_security_param(WIFI_WEBCONFIG, "Old", tgt_vap_index, &mgr_vap_info->u.bss_info.security);
                    print_wifi_hal_vap_security_param(WIFI_WEBCONFIG, "New", tgt_vap_index, &vap_info->u.bss_info.security);
                }
#ifdef FEATURE_SUPPORT_WPS
                if (memcmp(&mgr_vap_info->u.bss_info.wps, &vap_info->u.bss_info.wps, sizeof(wifi_wps_t))) {
                    print_wifi_hal_vap_wps_data(WIFI_WEBCONFIG, "Old", tgt_vap_index, &mgr_vap_info->u.bss_info.wps);
                    print_wifi_hal_vap_wps_data(WIFI_WEBCONFIG, "New", tgt_vap_index, &vap_info->u.bss_info.wps);
                }
#endif
            }

            p_tgt_vap_map = (wifi_vap_info_map_t *) malloc(sizeof(wifi_vap_info_map_t));
            if(p_tgt_vap_map == NULL ) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Failed to allocate memory.\n", __func__, __LINE__);
                return RETURN_ERR;
            }
            memset(p_tgt_vap_map, 0, sizeof(wifi_vap_info_map_t));
            p_tgt_vap_map->num_vaps = 1;

            memcpy(&p_tgt_vap_map->vap_array[0], vap_info, sizeof(wifi_vap_info_t));
            memset(&tgt_rdk_vap_info, 0, sizeof(rdk_wifi_vap_info_t));
            memcpy(&tgt_rdk_vap_info, rdk_vap_info, sizeof(rdk_wifi_vap_info_t));

            start_wifi_sched_timer(vap_info->vap_index, ctrl, wifi_vap_sched);

            if (svc->update_fn(svc, tgt_radio_idx, p_tgt_vap_map, &tgt_rdk_vap_info) != RETURN_OK) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: failed to apply\n", __func__, __LINE__);
                memset(update_status, 0, sizeof(update_status));
                snprintf(update_status, sizeof(update_status), "%s %s", vap_names[i], "fail");
                apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_webconfig, wifi_event_webconfig_hal_result, update_status);
                free(p_tgt_vap_map);
                p_tgt_vap_map = NULL;
                return RETURN_ERR;
            }

            memset(update_status, 0, sizeof(update_status));
            snprintf(update_status, sizeof(update_status), "%s %s", vap_names[i], (ret == RETURN_OK)?"success":"fail");
            apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_webconfig, wifi_event_webconfig_hal_result, update_status);
            if (vap_svc_is_public(tgt_vap_index)) {
                wifi_util_dbg_print(WIFI_CTRL,"vapname is %s and %d \n",vap_info->vap_name,vap_info->u.bss_info.enabled);
                if (svc->event_fn != NULL) {
                    snprintf(pub.vap_name,sizeof(pub.vap_name),"%s",vap_info->vap_name);
                    pub.enabled = vap_info->u.bss_info.enabled;
                    svc->event_fn(svc, wifi_event_type_command, wifi_event_type_xfinity_enable,
                       vap_svc_event_none, &pub);
                }
            }
            /* XXX: This memcpy should be deleted later. Mgr's cache should be
             * updated only from WifiDb callbacks (see update_fn).
             *
             * Problems:
             * 1. memcpy would be executed even if wifi_hal_createVAP/webconfig_set_ow_core_vif_config failed
             * 2. MAC is updated by ow_core_update_vap_mac for XE2. Currently, schema_Wifi_VAP_Config doesn't have mac field
             * So, it won't be updated within update_fn -> wifidb_update_wifi_vap_info. Thats the reason why I leaved memcpy here. 
             */

            // Updating ignite enable/disable config via this memcpy
        memcpy(mgr_vap_info, &p_tgt_vap_map->vap_array[0], sizeof(wifi_vap_info_t));
        
        // This block of code is only used for updating VAP mac.
            //if (vap_info->vap_mode == wifi_vap_mode_ap && is_bssid_valid(p_tgt_vap_map->vap_array[0].u.bss_info.bssid)) {
            //    memcpy(vap_info->u.bss_info.bssid, p_tgt_vap_map->vap_array[0].u.bss_info.bssid, sizeof(mac_address_t));
            //}
            //else if (vap_info->vap_mode == wifi_vap_mode_sta && is_bssid_valid(p_tgt_vap_map->vap_array[0].u.sta_info.mac)){
            //    memcpy(vap_info->u.sta_info.mac, p_tgt_vap_map->vap_array[0].u.sta_info.mac, sizeof(mac_address_t));
           // }
            free(p_tgt_vap_map);

        } else {
            wifi_util_info_print(WIFI_WEBCONFIG, "%s:%d: Received vap config is same for %s, not applying\n",
                        __func__, __LINE__, vap_names[i]);
        }
    }

#if defined(CONFIG_IEEE80211BE) && !defined(CONFIG_GENERIC_MLO)
    update_mlo_rfc_enable(false);
#endif
    return RETURN_OK;
}

bool isgasConfigChanged(wifi_global_config_t *data_config)
{
    wifi_global_config_t  *mgr_global_config;
    mgr_global_config = get_wifidb_wifi_global_config();
    wifi_GASConfiguration_t mgr_gasconfig, data_gasconfig;
    mgr_gasconfig = mgr_global_config->gas_config;
    data_gasconfig = data_config->gas_config;

    if (memcmp(&mgr_gasconfig,&data_gasconfig,sizeof(wifi_GASConfiguration_t)) != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"GasConfig param changed\n");
        return true;
    }
    return false;
}

bool isglobalParamChanged(wifi_global_config_t *data_config)
{
    wifi_global_config_t  *mgr_global_config;
    mgr_global_config = get_wifidb_wifi_global_config();
    wifi_global_param_t mgr_param, data_param;
    mgr_param = mgr_global_config->global_parameters;
    data_param = data_config->global_parameters;

    if (memcmp(&mgr_param,&data_param, sizeof(wifi_global_param_t)) != 0) {
        wifi_util_dbg_print(WIFI_CTRL,"Global param changed\n");
        return true;
    }
    return false;
}

static bool is_memwraptool_param_changed(wifi_global_config_t *data_config)
{
    wifi_global_config_t *mgr_global_config = get_wifidb_wifi_global_config();
    memwraptool_config_t *mgr_memwraptool_config =
        &mgr_global_config->global_parameters.memwraptool;
    memwraptool_config_t *data_memwraptool_config = &data_config->global_parameters.memwraptool;

    if (memcmp(mgr_memwraptool_config, data_memwraptool_config, sizeof(memwraptool_config_t)) !=
        0) {
        wifi_util_dbg_print(WIFI_CTRL, "memwraptool param changed\n");
        return true;
    }

    return false;
}

int webconfig_stats_config_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    stats_config_t  *mgr_stats_config, *dec_stats_config, *temp_stats_config;
    hash_map_t *mgr_cfg_map, *dec_cfg_map;
    int ret = RETURN_OK;
    char key[64] = {0};

    wifi_util_dbg_print(WIFI_CTRL,"%s %d \n", __func__, __LINE__);

    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    mgr_cfg_map = mgr->stats_config_map;
    dec_cfg_map = data->stats_config_map;

    if (dec_cfg_map == NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s %d NULL pointer \n", __func__, __LINE__);
        ret = RETURN_ERR;
        goto free_data;
    }

    if (mgr_cfg_map == dec_cfg_map) {
        wifi_util_dbg_print(WIFI_CTRL,"%s %d Same data returning \n", __func__, __LINE__);
        ret = RETURN_OK;
        goto free_data;
    }

    if (mgr_cfg_map != NULL) {
        mgr_stats_config = hash_map_get_first(mgr_cfg_map);
        while (mgr_stats_config != NULL) {
            if (hash_map_get(dec_cfg_map, mgr_stats_config->stats_cfg_id) == NULL) {
                //Notification for delete
                //notify_observer(mgr_stats_config);
                memset(key, 0, sizeof(key));
                snprintf(key, sizeof(key), "%s",  mgr_stats_config->stats_cfg_id);
                mgr_stats_config = hash_map_get_next(mgr_cfg_map, mgr_stats_config);
                temp_stats_config = hash_map_remove(mgr_cfg_map, key);
                if (temp_stats_config != NULL) {
                    free(temp_stats_config);
                }
            } else {
                mgr_stats_config = hash_map_get_next(mgr_cfg_map, mgr_stats_config);
            }
        }
    }

    if (dec_cfg_map != NULL) {
        dec_stats_config = hash_map_get_first(dec_cfg_map);
        while (dec_stats_config != NULL) {
            mgr_stats_config = hash_map_get(mgr_cfg_map, dec_stats_config->stats_cfg_id);
            if (mgr_stats_config == NULL) {
                mgr_stats_config = (stats_config_t *)malloc(sizeof(stats_config_t));
                if (mgr_stats_config == NULL) {
                    wifi_util_dbg_print(WIFI_CTRL,"%s %d NULL pointer \n", __func__, __LINE__);
                    ret = RETURN_ERR;
                    goto free_data;
                }
                memset(mgr_stats_config, 0, sizeof(stats_config_t));
                memcpy(mgr_stats_config, dec_stats_config, sizeof(stats_config_t));
                hash_map_put(mgr_cfg_map, strdup(mgr_stats_config->stats_cfg_id), mgr_stats_config);
                //Notification for new entry
                //notify_observer(mgr_stats_config);
            } else {
                memcpy(mgr_stats_config, dec_stats_config, sizeof(stats_config_t));
                //Notification for update
                //notify_observer(mgr_stats_config);
            }
            dec_stats_config = hash_map_get_next(dec_cfg_map, dec_stats_config);
        }
    }

  free_data:
    if (dec_cfg_map != NULL) {
        wifi_util_dbg_print(WIFI_CTRL,"%s %d Freeing Decoded Data \n", __func__, __LINE__);
        dec_stats_config = hash_map_get_first(dec_cfg_map);
        while (dec_stats_config != NULL) {
            memset(key, 0, sizeof(key));
            snprintf(key, sizeof(key), "%s",  dec_stats_config->stats_cfg_id);
            dec_stats_config = hash_map_get_next(dec_cfg_map, dec_stats_config);
            temp_stats_config = hash_map_remove(dec_cfg_map, key);
            if (temp_stats_config != NULL) {
                free(temp_stats_config);
            }
        }
        hash_map_destroy(dec_cfg_map);
        dec_cfg_map = NULL;
    }

    return ret;
}


int webconfig_steering_clients_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    band_steering_clients_t  *mgr_steering_client, *dec_steering_client, *temp_steering_client;
    hash_map_t *mgr_cfg_map, *dec_cfg_map;
    int ret = RETURN_OK;
    char key[64] = {0};

    wifi_util_dbg_print(WIFI_MGR,"%s %d \n", __func__, __LINE__);

    if (data == NULL) {
        wifi_util_error_print(WIFI_MGR, "%s:%d data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    mgr_cfg_map = mgr->steering_client_map;
    dec_cfg_map = data->steering_client_map;

    if (dec_cfg_map == NULL) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d NULL pointer \n", __func__, __LINE__);
        ret = RETURN_ERR;
        goto free_data;
    }

    if (mgr_cfg_map == dec_cfg_map) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d Same data returning \n", __func__, __LINE__);
        ret = RETURN_OK;
        goto free_data;
    }

    if (mgr_cfg_map != NULL) {
        mgr_steering_client = hash_map_get_first(mgr_cfg_map);
        while (mgr_steering_client != NULL) {
            if (hash_map_get(dec_cfg_map, mgr_steering_client->steering_client_id) == NULL) {
                //Notification for delete
                //notify_observer(mgr_steering_client);
                memset(key, 0, sizeof(key));
                snprintf(key, sizeof(key), "%s",  mgr_steering_client->steering_client_id);
                mgr_steering_client = hash_map_get_next(mgr_cfg_map, mgr_steering_client);
                temp_steering_client = hash_map_remove(mgr_cfg_map, key);
                if (temp_steering_client != NULL) {
                    free(temp_steering_client);
                }
            } else {
                mgr_steering_client = hash_map_get_next(mgr_cfg_map, mgr_steering_client);
            }
        }
    }

    if (dec_cfg_map != NULL) {
        dec_steering_client = hash_map_get_first(dec_cfg_map);
        while (dec_steering_client != NULL) {
            mgr_steering_client = hash_map_get(mgr_cfg_map, dec_steering_client->steering_client_id);
            if (mgr_steering_client == NULL) {
                mgr_steering_client = (band_steering_clients_t *)malloc(sizeof(band_steering_clients_t));
                if (mgr_steering_client == NULL) {
                    wifi_util_dbg_print(WIFI_MGR,"%s %d NULL pointer \n", __func__, __LINE__);
                    ret = RETURN_ERR;
                    goto free_data;
                }
                memset(mgr_steering_client, 0, sizeof(band_steering_clients_t));
                memcpy(mgr_steering_client, dec_steering_client, sizeof(band_steering_clients_t));
                hash_map_put(mgr_cfg_map, strdup(mgr_steering_client->steering_client_id), mgr_steering_client);
                //notify_observer(mgr_steering_client);
            } else {
                memcpy(mgr_steering_client, dec_steering_client, sizeof(band_steering_clients_t));
                //notify_observer(mgr_steering_client);
            }
            dec_steering_client = hash_map_get_next(dec_cfg_map, dec_steering_client);
        }
    }

  free_data:
    if (dec_cfg_map != NULL) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d Freeing Decoded Data \n", __func__, __LINE__);
        dec_steering_client = hash_map_get_first(dec_cfg_map);
        while (dec_steering_client != NULL) {
            memset(key, 0, sizeof(key));
            snprintf(key, sizeof(key), "%s",  dec_steering_client->steering_client_id);
            dec_steering_client = hash_map_get_next(dec_cfg_map, dec_steering_client);
            temp_steering_client = hash_map_remove(dec_cfg_map, key);
            if (temp_steering_client != NULL) {
                free(temp_steering_client);
            }
        }
        hash_map_destroy(dec_cfg_map);
        dec_cfg_map = NULL;
    }

    return ret;
}


int webconfig_steering_config_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{

    wifi_mgr_t *mgr = get_wifimgr_obj();
    steering_config_t *mgr_steer_config, *dec_steer_config, *temp_steer_config;
    hash_map_t *mgr_cfg_map, *dec_cfg_map;
    int ret = RETURN_OK;
    char key[64] = {0};

    wifi_util_dbg_print(WIFI_MGR,"%s %d \n", __func__, __LINE__);

    if (data == NULL) {
        wifi_util_error_print(WIFI_MGR,"%s:%d: data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    mgr_cfg_map = mgr->steering_config_map;
    dec_cfg_map = data->steering_config_map;

    if (dec_cfg_map == NULL) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d NULL pointer \n", __func__, __LINE__);
        ret = RETURN_ERR;
        goto free_data;
    }

    if (mgr_cfg_map == dec_cfg_map) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d Same data returning \n", __func__, __LINE__);
        ret = RETURN_OK;
        goto free_data;
    }

    if (mgr_cfg_map != NULL) {
        mgr_steer_config = hash_map_get_first(mgr_cfg_map);
        while (mgr_steer_config != NULL) {
            if (hash_map_get(dec_cfg_map, mgr_steer_config->steering_cfg_id) == NULL) {
                //Notification for delete
                //notify_observer(mgr_steer_config);
                memset(key, 0, sizeof(key));
                snprintf(key, sizeof(key), "%s",  mgr_steer_config->steering_cfg_id);
                mgr_steer_config = hash_map_get_next(mgr_cfg_map, mgr_steer_config);
                temp_steer_config = hash_map_remove(mgr_cfg_map, key);
                if (temp_steer_config != NULL) {
                    free(temp_steer_config);
                }
            } else {
                mgr_steer_config = hash_map_get_next(mgr_cfg_map, mgr_steer_config);
            }
        }
    }

    if (dec_cfg_map != NULL) {
        dec_steer_config = hash_map_get_first(dec_cfg_map);
        while (dec_steer_config != NULL) {
            mgr_steer_config = hash_map_get(mgr_cfg_map, dec_steer_config->steering_cfg_id);
            if (mgr_steer_config == NULL) {
                mgr_steer_config = (steering_config_t *)malloc(sizeof(steering_config_t));
                if (mgr_steer_config == NULL) {
                    wifi_util_dbg_print(WIFI_MGR,"%s %d NULL pointer \n", __func__, __LINE__);
                    ret = RETURN_ERR;
                    goto free_data;
                }
                memset(mgr_steer_config, 0, sizeof(steering_config_t));
                memcpy(mgr_steer_config, dec_steer_config, sizeof(steering_config_t));
                hash_map_put(mgr_cfg_map, strdup(mgr_steer_config->steering_cfg_id), mgr_steer_config);
                //notify_observer(mgr_steer_config);
            } else {
                memcpy(mgr_steer_config, dec_steer_config, sizeof(steering_config_t));
                //notify_observer(mgr_steer_config);
            }
            dec_steer_config = hash_map_get_next(dec_cfg_map, dec_steer_config);
        }
    }
  free_data:
    if (dec_cfg_map != NULL) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d Freeing Decoded Data \n", __func__, __LINE__);
        dec_steer_config = hash_map_get_first(dec_cfg_map);
        while (dec_steer_config != NULL) {
            memset(key, 0, sizeof(key));
            snprintf(key, sizeof(key), "%s", dec_steer_config->steering_cfg_id);
            dec_steer_config = hash_map_get_next(dec_cfg_map, dec_steer_config);
            temp_steer_config = hash_map_remove(dec_cfg_map, key);
            if (temp_steer_config != NULL) {
                free(temp_steer_config);
            }
        }
        hash_map_destroy(dec_cfg_map);
        dec_cfg_map = NULL;
    }

    return ret;
}

int webconfig_vif_neighbors_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{

    wifi_mgr_t *mgr = get_wifimgr_obj();
    vif_neighbors_t *mgr_vif_neighbors, *dec_vif_neighbors, *temp_vif_neighbors;
    hash_map_t *mgr_cfg_map, *dec_cfg_map;
    int ret = RETURN_OK;
    char key[64] = {0};

    wifi_util_dbg_print(WIFI_MGR,"%s %d \n", __func__, __LINE__);

    if (data == NULL) {
        wifi_util_error_print(WIFI_MGR, "%s:%d data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    mgr_cfg_map = mgr->vif_neighbors_map;
    dec_cfg_map = data->vif_neighbors_map;

    if (dec_cfg_map == NULL) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d NULL pointer \n", __func__, __LINE__);
        ret = RETURN_ERR;
        goto free_data;
    }

    if (mgr_cfg_map == dec_cfg_map) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d Same data returning \n", __func__, __LINE__);
        ret = RETURN_OK;
        goto free_data;
    }

    if (mgr_cfg_map != NULL) {
        mgr_vif_neighbors = hash_map_get_first(mgr_cfg_map);
        while (mgr_vif_neighbors != NULL) {
            if (hash_map_get(dec_cfg_map, mgr_vif_neighbors->neighbor_id) == NULL) {
                //Notification for delete
                //notify_observer(mgr_vif_neighbors);
                memset(key, 0, sizeof(key));
                snprintf(key, sizeof(key), "%s",  mgr_vif_neighbors->neighbor_id);
                mgr_vif_neighbors = hash_map_get_next(mgr_cfg_map, mgr_vif_neighbors);
                temp_vif_neighbors = hash_map_remove(mgr_cfg_map, key);
                if (temp_vif_neighbors != NULL) {
                    free(temp_vif_neighbors);
                }
            } else {
                mgr_vif_neighbors = hash_map_get_next(mgr_cfg_map, mgr_vif_neighbors);
            }
        }
    }

    if (dec_cfg_map != NULL) {
        dec_vif_neighbors = hash_map_get_first(dec_cfg_map);
        while (dec_vif_neighbors != NULL) {
            mgr_vif_neighbors = hash_map_get(mgr_cfg_map, dec_vif_neighbors->neighbor_id);
            if (mgr_vif_neighbors == NULL) {
                mgr_vif_neighbors = (vif_neighbors_t *)malloc(sizeof(vif_neighbors_t));
                if (mgr_vif_neighbors == NULL) {
                    wifi_util_dbg_print(WIFI_MGR,"%s %d NULL pointer \n", __func__, __LINE__);
                    ret = RETURN_ERR;
                    goto free_data;
                }
                memset(mgr_vif_neighbors, 0, sizeof(vif_neighbors_t));
                memcpy(mgr_vif_neighbors, dec_vif_neighbors, sizeof(vif_neighbors_t));
                hash_map_put(mgr_cfg_map, strdup(mgr_vif_neighbors->neighbor_id), mgr_vif_neighbors);
                //notify_observer(mgr_vif_neighbors);
            } else {
                memcpy(mgr_vif_neighbors, dec_vif_neighbors, sizeof(vif_neighbors_t));
                //notify_observer(mgr_vif_neighbors);
            }
            dec_vif_neighbors = hash_map_get_next(dec_cfg_map, dec_vif_neighbors);
        }
    }
  free_data:
    if (dec_cfg_map != NULL) {
        wifi_util_dbg_print(WIFI_MGR,"%s %d Freeing Decoded Data \n", __func__, __LINE__);
        dec_vif_neighbors = hash_map_get_first(dec_cfg_map);
        while (dec_vif_neighbors != NULL) {
            memset(key, 0, sizeof(key));
            snprintf(key, sizeof(key), "%s", dec_vif_neighbors->neighbor_id);
            dec_vif_neighbors = hash_map_get_next(dec_cfg_map, dec_vif_neighbors);
            temp_vif_neighbors = hash_map_remove(dec_cfg_map, key);
            if (temp_vif_neighbors != NULL) {
                free(temp_vif_neighbors);
            }
        }
        hash_map_destroy(dec_cfg_map);
        dec_cfg_map = NULL;
    }

    return ret;
}

bool ignite_config_equal(const ignite_config_t *mgr_ignite_config, const ignite_config_t *data_ignite_config) {
    return (mgr_ignite_config->SNR_difference == data_ignite_config->SNR_difference) &&
           (mgr_ignite_config->min_chanutil_threshold == data_ignite_config->min_chanutil_threshold) &&
           (mgr_ignite_config->max_chanutil_threshold == data_ignite_config->max_chanutil_threshold);
}

static int webconfig_ignite_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    if (mgr == NULL) {
        wifi_util_error_print(WIFI_CTRL, "[%s %d] Null data\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    // Validate array bounds
    if ((data == NULL) || (data->ignite_config == NULL)) {
        wifi_util_error_print(WIFI_CTRL, "[%s %d] ignite_config array is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    for (UINT index = 0; index < getNumberRadios(); index++){
        ignite_config_t *data_ignite_config = &data->ignite_config[index];
        if (data_ignite_config->ignite_name[0] == '\0') {
            wifi_util_error_print(WIFI_CTRL, "[%s %d] Skipping invalid ignite config at index %u\n", __func__, __LINE__, index);
            continue;
        }
        if (ignite_config_equal(&mgr->ignite_config[index], data_ignite_config)) {
            wifi_util_dbg_print(WIFI_CTRL, "Same config - skipping update for %s\n", data_ignite_config->ignite_name);
            continue;
        }

        wifi_util_info_print(WIFI_CTRL, "[%s %d] Ignite config changed for %s Configs : [%f %f %f]\n", __func__, __LINE__, data_ignite_config->ignite_name, data_ignite_config->min_chanutil_threshold, data_ignite_config->max_chanutil_threshold, data_ignite_config->SNR_difference);

        if ((wifidb_update_ignite_config(data_ignite_config)) != 0) {
            wifi_util_dbg_print(WIFI_CTRL, "Failed to update the ignite config\n");
            return RETURN_ERR;
        }
    }
    wifi_util_dbg_print(WIFI_CTRL, "[%s %d] Ignite config updated successfully\n", __func__, __LINE__);
    return RETURN_OK;
}


static int webconfig_memwraptool_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    wifi_global_config_t *data_global_config = &data->config;

    if (!is_memwraptool_param_changed(data_global_config)) {
        return RETURN_OK;
    }

    if (update_wifi_global_config(&data_global_config->global_parameters) == -1) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d memwraptool config value is not updated in DB\n",
            __func__, __LINE__);
        return RETURN_ERR;
    }

    return RETURN_OK;
}

int webconfig_global_config_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    wifi_util_dbg_print(WIFI_CTRL,"Inside webconfig_global_config_apply\n");
    wifi_global_param_t *param;
    wifi_global_config_t *data_global_config;
    data_global_config = &data->config;
    bool global_param_changed = false;
    bool gas_config_changed = false;
    global_param_changed = isglobalParamChanged(data_global_config);
    gas_config_changed = isgasConfigChanged(data_global_config);

   /* If neither GasConfig nor Global params are modified */
    if(!global_param_changed && !gas_config_changed) {
        wifi_util_dbg_print(WIFI_CTRL,"Neither Gasconfig nor globalparams are modified");
        return RETURN_ERR;
    }

    if (global_param_changed) {
        param = &data_global_config->global_parameters;
        wifi_global_config_t *mgr_global_config = get_wifidb_wifi_global_config();

        wifi_hal_set_mgt_frame_rate_limit(param->mgt_frame_rate_limit_enable,
            param->mgt_frame_rate_limit, param->mgt_frame_rate_limit_window_size,
            param->mgt_frame_rate_limit_cooldown_time);

        if (mgr_global_config->global_parameters.ignite_link_quality_threshold !=
            param->ignite_link_quality_threshold) {
            wifi_util_info_print(WIFI_CTRL,
                "%s:%d ignite_link_quality_threshold changed from %lf to %lf\n", __func__, __LINE__,
                mgr_global_config->global_parameters.ignite_link_quality_threshold,
                param->ignite_link_quality_threshold);

            linkquality_data_t *lq_data = (linkquality_data_t *)malloc(sizeof(linkquality_data_t));
            if (lq_data == NULL) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to allocate linkquality_data_t\n",
                    __func__, __LINE__);
                return RETURN_ERR;
            }
            memset(lq_data, 0, sizeof(linkquality_data_t));
            lq_data->server_arg.threshold = param->ignite_link_quality_threshold;

            apps_mgr_link_quality_event(&ctrl->apps_mgr, wifi_event_type_exec,
                wifi_event_exec_link_param_reinit, lq_data, sizeof(linkquality_data_t));
        }

        wifi_util_dbg_print(WIFI_CTRL,
            "Global config value is changed hence update the global config in DB\n");
        if (update_wifi_global_config(param) == -1) {
            wifi_util_dbg_print(WIFI_CTRL, "Global config value is not updated in DB\n");
            return RETURN_ERR;
        }
    }

   if (gas_config_changed) {
        wifi_util_dbg_print(WIFI_CTRL,"Gas config value is changed hence update the gas config in DB\n");
        if(update_wifi_gas_config(data_global_config->gas_config.AdvertisementID,&data_global_config->gas_config) == -1) {
            wifi_util_dbg_print(WIFI_CTRL,"Gas config value is not updated in DB\n");
            return RETURN_ERR;
        }
    }
    return RETURN_OK;
}

int webconfig_nasta_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    nasta_query_t *query;
    nasta_response_t response;
    unsigned int oc_idx, ch_idx, sta_idx;
    int rc;
    raw_data_t rdata;
    webconfig_subdoc_data_t resp_data;
    webconfig_t *config;

    if (ctrl == NULL || data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: NULL pointer\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    query = &data->nasta_query;
    config = &ctrl->webconfig;
    memset(&response, 0, sizeof(nasta_response_t));

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Processing NaSta query: vap=%u, %u opclass entries\n",
        __func__, __LINE__, query->vap_index, query->num_opclass);

    for (oc_idx = 0; oc_idx < query->num_opclass && oc_idx < MAX_NASTA_OPCLASS_ENTRIES; oc_idx++) {
        nasta_opclass_entry_t *oc = &query->opclass_list[oc_idx];

        for (ch_idx = 0; ch_idx < oc->channels_length && ch_idx < MAX_NASTA_CHANNELS; ch_idx++) {
            nasta_channel_entry_t *ch = &oc->channels[ch_idx];

            for (sta_idx = 0; sta_idx < ch->sta_list_length && sta_idx < MAX_NASTA_STA_PER_CHANNEL; sta_idx++) {
                wifi_na_sta_req_params_t req_params;
                wifi_na_sta_info_t sta_info;

                if (response.num_sta >= MAX_NASTA_RESPONSE_STAS) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d: Response STA list full (%d)\n",
                        __func__, __LINE__, MAX_NASTA_RESPONSE_STAS);
                    goto publish_response;
                }

                memset(&req_params, 0, sizeof(req_params));
                memset(&sta_info, 0, sizeof(sta_info));

                memcpy(req_params.sta_mac, ch->sta_macs[sta_idx], sizeof(mac_address_t));
                req_params.op_class = oc->opclass;
                req_params.channel = ch->channel;

                rc = wifi_getNASta(query->vap_index, &req_params, &sta_info);
                if (rc != WIFI_HAL_SUCCESS) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d: wifi_getNASta failed for STA "
                        "%02X:%02X:%02X:%02X:%02X:%02X on ch %u (rc=%d)\n",
                        __func__, __LINE__,
                        ch->sta_macs[sta_idx][0], ch->sta_macs[sta_idx][1],
                        ch->sta_macs[sta_idx][2], ch->sta_macs[sta_idx][3],
                        ch->sta_macs[sta_idx][4], ch->sta_macs[sta_idx][5],
                        ch->channel, rc);
                    continue;
                }

                memcpy(&response.sta_list[response.num_sta], &sta_info, sizeof(wifi_na_sta_info_t));
                response.num_sta++;
            }
        }
    }

publish_response:
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: NaSta query complete, %u STAs in response\n",
        __func__, __LINE__, response.num_sta);

    /* Encode the response as JSON and publish via RBUS event */
    memset(&resp_data, 0, sizeof(webconfig_subdoc_data_t));
    resp_data.type = webconfig_subdoc_type_nasta_query;
    resp_data.descriptor = webconfig_data_descriptor_decoded;
    resp_data.u.decoded.nasta_response = &response;
    memcpy(&resp_data.u.decoded.hal_cap, &data->hal_cap, sizeof(wifi_hal_capability_t));

    webconfig_subdoc_t *nasta_doc = &config->subdocs[webconfig_subdoc_type_nasta_query];
    if (nasta_doc->encode_subdoc(config, &resp_data) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Failed to encode NaSta response\n",
            __func__, __LINE__);
        return RETURN_ERR;
    }

    if (resp_data.u.encoded.raw != NULL) {
        memset(&rdata, 0, sizeof(raw_data_t));
        rdata.data_type = bus_data_type_string;
        rdata.raw_data.bytes = (void *)resp_data.u.encoded.raw;
        rdata.raw_data_len = (strlen(resp_data.u.encoded.raw) + 1);

        rc = get_bus_descriptor()->bus_event_publish_fn(&ctrl->handle,
            WIFI_NASTA_RESPONSE_EVENT, &rdata);
        if (rc != bus_error_success) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d: Failed to publish NaSta response event (rc=%d)\n",
                __func__, __LINE__, rc);
        } else {
            wifi_util_info_print(WIFI_CTRL,
                "%s:%d: Published NaSta response: %u STAs\n",
                __func__, __LINE__, response.num_sta);
        }

        free(resp_data.u.encoded.raw);
    }

    return RETURN_OK;
}

int webconfig_cac_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    wifi_util_dbg_print(WIFI_CTRL,"Inside webconfig_cac_apply\n");
    unsigned int vap_index;
    unsigned int radio_index;
    wifi_vap_info_map_t *l_vap_maps;
    int apply_ret = RETURN_OK;

    //Apply the CAC Data
    for(radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
        l_vap_maps = get_wifidb_vap_map(radio_index);
        for (vap_index = 0; vap_index < getNumberVAPsPerRadio(radio_index); vap_index++) {
            wifi_util_dbg_print(WIFI_CTRL,"Comparing cac config\n");
            unsigned int tgt_vap_index = l_vap_maps->vap_array[vap_index].vap_index;
            if (!isVapHotspot(tgt_vap_index)) {
                wifi_util_dbg_print(WIFI_CTRL,
                    "%s:%d Skipping cac config apply for non hotspot vap: %d \n", __func__,
                    __LINE__, tgt_vap_index);
                continue;
            }
            if (is_preassoc_cac_config_changed(&l_vap_maps->vap_array[vap_index], &data->radios[radio_index].vaps.vap_map.vap_array[vap_index])
                || is_postassoc_cac_config_changed(&l_vap_maps->vap_array[vap_index], &data->radios[radio_index].vaps.vap_map.vap_array[vap_index])) {
                // cac or tcm data changed apply
                int ret = wifidb_update_wifi_cac_config(&data->radios[radio_index].vaps.vap_map);
                if (ret != RETURN_OK) {
                    wifi_util_error_print(WIFI_CTRL,
                        "%s:%d: Failed to update cac config for radio: %u ret:%d\n", __func__,
                        __LINE__, radio_index, ret);
                    apply_ret = ret;
                }
            } else {
                wifi_util_info_print(WIFI_CTRL, "%s:%d: Received vap config is same for %d, not applying\n",
                            __func__, __LINE__, vap_index);
            }
        }
    }
    return apply_ret;
}

#define L2NET_MAX_INSTANCES 32
#define L2NET_NAME "dmsb.l2net.%d.Name"
#define L2NET_WIFI_MEMBERS "dmsb.l2net.%d.Members.OneWiFi"

static const wifi_interface_name_idex_map_t *repurposed_vap_if_prop(unsigned int vap_index)
{
    wifi_platform_property_t *prop = &get_wifimgr_obj()->hal_cap.wifi_prop;
    unsigned int i;

    for (i = 0; i < MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO; i++) {
        if ((prop->interface_map[i].vap_name[0] != '\0') &&
            (prop->interface_map[i].index == vap_index)) {
            return &prop->interface_map[i];
        }
    }
    return NULL;
}

static int l2net_instance(wifi_ccsp_desc_t *ccsp, const char *bridge_name)
{
    char name[64], value[64];
    int i;

    for (i = 1; i <= L2NET_MAX_INSTANCES; i++) {
        snprintf(name, sizeof(name), L2NET_NAME, i);
        if ((ccsp->psm_get_value_fn(name, value, sizeof(value)) != NULL) &&
            (strcmp(value, bridge_name) == 0)) {
            return i;
        }
    }
    return -1;
}

static int l2net_set_wifi_member(wifi_ccsp_desc_t *ccsp, int instance, const char *ifname,
    bool member)
{
    char name[64], value[256], list[256] = { 0 };
    char *token, *rest = NULL;
    bool listed = false;
    size_t len = 0;

    snprintf(name, sizeof(name), L2NET_WIFI_MEMBERS, instance);
    if (ccsp->psm_get_value_fn(name, value, sizeof(value)) == NULL) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: %s not in PSM, left alone\n", __func__, __LINE__,
            name);
        return RETURN_OK;
    }
    for (token = strtok_r(value, " ", &rest); token != NULL; token = strtok_r(NULL, " ", &rest)) {
        if (strcmp(token, ifname) == 0) {
            listed = true;
            if (!member) {
                continue;
            }
        }
        len += snprintf(list + len, sizeof(list) - len, "%s%s", (len != 0) ? " " : "", token);
        if (len >= sizeof(list)) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: %s is too long, left alone\n", __func__,
                __LINE__, name);
            return RETURN_ERR;
        }
    }
    if (listed == member) {
        return RETURN_OK;
    }
    if (member) {
        len += snprintf(list + len, sizeof(list) - len, "%s%s", (len != 0) ? " " : "", ifname);
        if (len >= sizeof(list)) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: %s is too long, left alone\n", __func__,
                __LINE__, name);
            return RETURN_ERR;
        }
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d: %s: %s %s -> '%s'\n", __func__, __LINE__, name,
        member ? "add" : "remove", ifname, list);
    if (ccsp->psm_set_value_fn(name, list) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to set %s to '%s'\n", __func__, __LINE__,
            name, list);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

static void l2net_members_check(const char *members, const char *ifname, bool *listed,
    bool *others)
{
    char list[256], *token, *rest = NULL;

    *listed = false;
    *others = false;
    snprintf(list, sizeof(list), "%s", members);
    for (token = strtok_r(list, " ", &rest); token != NULL; token = strtok_r(NULL, " ", &rest)) {
        if (strcmp(token, ifname) == 0) {
            *listed = true;
        } else {
            *others = true;
        }
    }
}

static int l2net_get_wifi_members(wifi_ccsp_desc_t *ccsp, int instance, char *value,
    unsigned int size, bool *present)
{
    char name[64], instance_name[64];

    snprintf(name, sizeof(name), L2NET_WIFI_MEMBERS, instance);
    *present = (ccsp->psm_get_value_fn(name, value, size) != NULL);
    if (*present) {
        return RETURN_OK;
    }
    snprintf(name, sizeof(name), L2NET_NAME, instance);
    if (ccsp->psm_get_value_fn(name, instance_name, sizeof(instance_name)) == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: PSM does not answer for l2net %d\n", __func__,
            __LINE__, instance);
        return RETURN_ERR;
    }
    value[0] = '\0';
    return RETURN_OK;
}

static int l2net_release_wifi_members(wifi_ccsp_desc_t *ccsp, int instance, const char *ifname)
{
    char name[64], value[256];
    bool present, listed, others;
    int fd;

    if (l2net_get_wifi_members(ccsp, instance, value, sizeof(value), &present) != RETURN_OK) {
        return RETURN_ERR;
    }
    if (!present) {
        return RETURN_OK;
    }
    l2net_members_check(value, ifname, &listed, &others);
    snprintf(name, sizeof(name), L2NET_WIFI_MEMBERS, instance);
    if (others) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: %s lists '%s', not only %s: not released\n",
            __func__, __LINE__, name, value, ifname);
        return RETURN_ERR;
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d: %s '%s' deleted, PSM restores it at boot\n", __func__,
        __LINE__, name, value);
    if (ccsp->psm_del_value_fn(name) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to delete %s\n", __func__, __LINE__, name);
        return RETURN_ERR;
    }
    fd = open(REPURPOSED_L2NET_RELEASED_FILE, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        close(fd);
    }
    return RETURN_OK;
}

static int l2net_restore_wifi_members(wifi_ccsp_desc_t *ccsp, int instance, const char *ifname,
    bool *changed)
{
    char name[64], value[256];
    bool present, listed, others;

    *changed = false;
    if (l2net_get_wifi_members(ccsp, instance, value, sizeof(value), &present) != RETURN_OK) {
        return RETURN_ERR;
    }
    l2net_members_check(value, ifname, &listed, &others);
    if (listed || others || (!present && (access(REPURPOSED_L2NET_RELEASED_FILE, F_OK) != 0))) {
        return RETURN_OK;
    }
    snprintf(name, sizeof(name), L2NET_WIFI_MEMBERS, instance);
    snprintf(value, sizeof(value), "%s", ifname);
    wifi_util_info_print(WIFI_CTRL, "%s:%d: %s restored to '%s'\n", __func__, __LINE__, name,
        value);
    if (ccsp->psm_set_value_fn(name, value) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to set %s to '%s'\n", __func__, __LINE__,
            name, value);
        return RETURN_ERR;
    }
    *changed = true;
    unlink(REPURPOSED_L2NET_RELEASED_FILE);
    return RETURN_OK;
}

int sync_repurposed_vap_bridge_members(bool repurposed)
{
    wifi_ccsp_desc_t *ccsp = &get_wificcsp_obj()->desc;
    int vap_index = getRepurposeTargetVapIndex(), private_instance, hotspot_instance, ret;
    const wifi_interface_name_idex_map_t *target, *private_2g;
    char cmd[64], members[256];
    bool changed = false, present;

    if ((vap_index < 0) || (ccsp->psm_get_value_fn == NULL) || (ccsp->psm_set_value_fn == NULL) ||
        (ccsp->psm_del_value_fn == NULL)) {
        return RETURN_OK;
    }
    target = repurposed_vap_if_prop(vap_index);
    private_2g = repurposed_vap_if_prop(getPrivateApFromRadioIndex(getRadioIndexFromAp(vap_index)));
    if ((target == NULL) || (private_2g == NULL) || (target->interface_name[0] == '\0') ||
        (target->bridge_name[0] == '\0') || (private_2g->bridge_name[0] == '\0') ||
        (strcmp(target->bridge_name, private_2g->bridge_name) == 0)) {
        return RETURN_OK;
    }
    hotspot_instance = l2net_instance(ccsp, target->bridge_name);
    private_instance = l2net_instance(ccsp, private_2g->bridge_name);
    if ((hotspot_instance < 0) || (private_instance < 0)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: no PSM l2net instance for %s (%d) or %s (%d)\n",
            __func__, __LINE__, target->bridge_name, hotspot_instance, private_2g->bridge_name,
            private_instance);
        return RETURN_OK;
    }
    if (l2net_get_wifi_members(ccsp, private_instance, members, sizeof(members), &present) !=
        RETURN_OK) {
        return RETURN_ERR;
    }
    if (!present) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: no Wi-Fi members record for l2net %d, left alone\n",
            __func__, __LINE__, private_instance);
        return RETURN_OK;
    }

    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: %s %s: private l2net %d, hotspot l2net %d\n", __func__,
        __LINE__, target->interface_name, repurposed ? "repurposed" : "hotspot", private_instance,
        hotspot_instance);
    ret = l2net_set_wifi_member(ccsp, private_instance, target->interface_name, false);
    if (repurposed) {
        ret |= l2net_release_wifi_members(ccsp, hotspot_instance, target->interface_name);
    } else {
        ret |= l2net_restore_wifi_members(ccsp, hotspot_instance, target->interface_name, &changed);
    }
    if (changed) {
        snprintf(cmd, sizeof(cmd), "sysevent set multinet-syncMembers %d", hotspot_instance);
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: %s\n", __func__, __LINE__, cmd);
        get_stubs_descriptor()->v_secure_system_fn(cmd);
    }
    return (ret == RETURN_OK) ? RETURN_OK : RETURN_ERR;
}

static void repurposed_security_start(wifi_ctrl_t *ctrl, bool convert_cache)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    wifi_vap_info_t *vap_info;
    unsigned int i, vap_index;

    pthread_mutex_lock(&mgr->data_cache_lock);
    for (i = 0; i < getTotalNumberVAPs(); i++) {
        vap_index = VAP_INDEX(mgr->hal_cap, i);
        if (!is_repurposed_security_vap(vap_index) ||
            ((vap_info = get_wifidb_vap_parameters(vap_index)) == NULL)) {
            continue;
        }
        repurposed_security_mode_get(&vap_info->u.bss_info.security,
            &ctrl->repurposed_security_original[vap_index]);
        if (convert_cache) {
            repurposed_security_convert(&vap_info->u.bss_info.security);
        }
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: %s configured security mode:%d, converted at "
            "boot:%d\n", __func__, __LINE__, vap_info->vap_name,
            ctrl->repurposed_security_original[vap_index].mode, convert_cache);
    }
    ctrl->repurposed_security_converted = true;
    pthread_mutex_unlock(&mgr->data_cache_lock);
}

static void repurposed_security_set_converted(wifi_ctrl_t *ctrl, bool converted)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();

    pthread_mutex_lock(&mgr->data_cache_lock);
    ctrl->repurposed_security_converted = converted;
    pthread_mutex_unlock(&mgr->data_cache_lock);
}

static int repurposed_security_apply(wifi_ctrl_t *ctrl)
{
    webconfig_subdoc_data_t *data;
    wifi_vap_info_t *vap_info;
    char *vap_names[MAX_VAP];
    unsigned int i, j, num_vaps = 0;
    int ret = RETURN_OK;

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: malloc failed, private vaps not applied\n",
            __func__, __LINE__);
        return RETURN_ERR;
    }
    webconfig_init_subdoc_data(data);
    for (i = 0; i < getNumberRadios(); i++) {
        for (j = 0; j < getNumberVAPsPerRadio(i); j++) {
            vap_info = &data->u.decoded.radios[i].vaps.vap_map.vap_array[j];
            if ((vap_info->vap_name[0] == '\0') ||
                !is_repurposed_security_converted_vap(ctrl, vap_info->vap_index) ||
                (num_vaps >= MAX_VAP)) {
                continue;
            }
            repurposed_security_mode_set(&vap_info->u.bss_info.security,
                &ctrl->repurposed_security_original[vap_info->vap_index]);
            vap_names[num_vaps++] = vap_info->vap_name;
        }
    }
    if (num_vaps > 0) {
        ret = webconfig_hal_vap_apply_by_name(ctrl, &data->u.decoded, vap_names, num_vaps);
    }
    free(data);
    return ret;
}

static int repurposed_security_stop(wifi_ctrl_t *ctrl)
{
    repurposed_security_set_converted(ctrl, false);
    if (repurposed_security_apply(ctrl) == RETURN_OK) {
        return RETURN_OK;
    }
    wifi_util_error_print(WIFI_CTRL, "%s:%d: configured security of the private vaps not applied, "
        "security conversion kept\n", __func__, __LINE__);
    repurposed_security_set_converted(ctrl, true);
    return RETURN_ERR;
}

static int repurposed_security_follow_role(wifi_ctrl_t *ctrl)
{
    int vap_index = getRepurposeTargetVapIndex();
    bool role = (vap_index >= 0) && isVapRepurposed(vap_index);

    if (role == ctrl->repurposed_security_converted) {
        return RETURN_OK;
    }
    if (role == false) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: vap_index:%d does not hold the role, security "
            "conversion stopped\n", __func__, __LINE__, vap_index);
        return repurposed_security_stop(ctrl);
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d: vap_index:%d holds the role, security conversion "
        "started\n", __func__, __LINE__, vap_index);
    repurposed_security_start(ctrl, false);
    if (repurposed_security_apply(ctrl) == RETURN_OK) {
        return RETURN_OK;
    }
    wifi_util_error_print(WIFI_CTRL, "%s:%d: security conversion of the private vaps failed, "
        "vap_index:%d gives the role back\n", __func__, __LINE__, vap_index);
    repurposed_security_stop(ctrl);
    webconfig_hal_repurposed_vap_apply(ctrl, false, NULL);
    return RETURN_ERR;
}

int init_repurposed_vap_config(void)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    int vap_index = getRepurposeTargetVapIndex();
    wifi_vap_info_t vap_info, *cache;

    mgr->ctrl.repurposed_vap_status = get_wifi_db_rfc_parameters()->repurposed_vap_enable;

    if ((vap_index < 0) || (get_wifi_db_rfc_parameters()->repurposed_vap_enable == false)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: boot: target vap_index:%d rfc:%d, not repurposed\n",
            __func__, __LINE__, vap_index, get_wifi_db_rfc_parameters()->repurposed_vap_enable);
        sync_repurposed_vap_bridge_members(false);
        return RETURN_OK;
    }

    cache = get_wifidb_vap_parameters(vap_index);
    if ((cache == NULL) ||
        (derive_repurposed_vap_config(&mgr->hal_cap.wifi_prop, mgr->radio_config, repurposed_vap_wpa2_get(),
             &vap_info) != webconfig_error_none)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d stays a hotspot\n", __func__,
            __LINE__, vap_index);
        sync_repurposed_vap_bridge_members(false);
        return RETURN_ERR;
    }

    if (sync_repurposed_vap_bridge_members(true) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d bridge membership not released, "
            "stays a hotspot\n", __func__, __LINE__, vap_index);
        sync_repurposed_vap_bridge_members(false);
        return RETURN_ERR;
    }

    pthread_mutex_lock(&mgr->data_cache_lock);
    memcpy(cache, &vap_info, sizeof(wifi_vap_info_t));
    pthread_mutex_unlock(&mgr->data_cache_lock);
    sync_repurposed_vap_acl(vap_index, false);

    repurposed_security_start(&mgr->ctrl, true);

    wifi_util_info_print(WIFI_CTRL, "%s:%d: vap_index:%d repurposed into the private network\n",
        __func__, __LINE__, vap_index);
    return RETURN_OK;
}

static int webconfig_hal_repurposed_vap_restore(wifi_ctrl_t *ctrl, int vap_index)
{
    wifi_vap_info_map_t *map;
    rdk_wifi_vap_info_t rdk_vap_info;
    vap_svc_t *svc = get_svc_by_type(ctrl, vap_svc_type_public);
    wifi_vap_info_t *vap_cache = get_wifidb_vap_parameters(vap_index);
    rdk_wifi_vap_info_t *rdk_cache = get_wifidb_rdk_vap_info(vap_index);
    unsigned int tunnel_status = DEVICE_TUNNEL_DOWN;
    int ret;

    if ((svc == NULL) || (vap_cache == NULL) || (rdk_cache == NULL) ||
        (wifidb_reload_wifi_vap_config(getVAPName(vap_index)) != RETURN_OK)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d hotspot config not restored\n",
            __func__, __LINE__, vap_index);
        return RETURN_ERR;
    }

    map = (wifi_vap_info_map_t *)calloc(1, sizeof(wifi_vap_info_map_t));
    if (map == NULL) {
        return RETURN_ERR;
    }
    map->num_vaps = 1;
    memcpy(&map->vap_array[0], vap_cache, sizeof(wifi_vap_info_t));
    memcpy(&rdk_vap_info, rdk_cache, sizeof(rdk_vap_info));

    bus_get_vap_init_parameter(WIFI_DEVICE_TUNNEL_STATUS, &tunnel_status);
    map->vap_array[0].u.bss_info.enabled = (tunnel_status == DEVICE_TUNNEL_UP) &&
        get_wifi_db_rfc_parameters()->hotspot_secure_2g_last_enabled;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: vap_index:%d restoring the hotspot: tunnel:%u "
        "enabled:%d bridge:%s\n", __func__, __LINE__, vap_index, tunnel_status,
        map->vap_array[0].u.bss_info.enabled, map->vap_array[0].bridge_name);

    ret = svc->update_fn(svc, map->vap_array[0].radio_index, map, &rdk_vap_info);
    free(map);
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d hotspot not restored:%d\n", __func__,
            __LINE__, vap_index, ret);
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: vap_index:%d hotspot restored\n", __func__,
            __LINE__, vap_index);
    }
    sync_repurposed_vap_bridge_members(false);
    return ret;
}

static int repurposed_vap_apply(wifi_ctrl_t *ctrl, bool enable, const wifi_vap_info_t *vap_config,
    bool force)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    int vap_index = getRepurposeTargetVapIndex();
    wifi_vap_info_map_t *map;
    rdk_wifi_vap_info_t rdk_vap_info, *rdk_cache;
    vap_svc_t *svc = get_svc_by_type(ctrl, vap_svc_type_private);
    bool repurposed;
    int ret;

    if (vap_index < 0) {
        return enable ? RETURN_ERR : RETURN_OK;
    }
    repurposed = isVapRepurposed(vap_index);
    wifi_util_dbg_print(WIFI_CTRL,
        "%s:%d: vap_index:%d enable:%d repurposed:%d config:%s force:%d\n", __func__, __LINE__,
        vap_index, enable, repurposed, (vap_config != NULL) ? "request" : "derived", force);
    if (enable == false) {
        return repurposed ? webconfig_hal_repurposed_vap_restore(ctrl, vap_index) : RETURN_OK;
    }

    map = (wifi_vap_info_map_t *)calloc(1, sizeof(wifi_vap_info_map_t));
    rdk_cache = get_wifidb_rdk_vap_info(vap_index);
    if ((map == NULL) || (svc == NULL) || (rdk_cache == NULL)) {
        free(map);
        return RETURN_ERR;
    }
    map->num_vaps = 1;
    memcpy(&rdk_vap_info, rdk_cache, sizeof(rdk_vap_info));
#if defined(_WNXL11BWL_PRODUCT_REQ_)
    force |= !rdk_vap_info.exists;
#endif
    if (vap_config != NULL) {
        memcpy(&map->vap_array[0], vap_config, sizeof(wifi_vap_info_t));
    } else if (derive_repurposed_vap_config(&mgr->hal_cap.wifi_prop, mgr->radio_config,
                   repurposed_vap_wpa2_get(), &map->vap_array[0]) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d cannot be derived from the private "
            "vaps\n", __func__, __LINE__, vap_index);
        free(map);
        if (repurposed) {
            webconfig_hal_repurposed_vap_restore(ctrl, vap_index);
        }
        return RETURN_ERR;
    }
    if (repurposed && !force &&
        (is_vap_param_config_changed(get_wifidb_vap_parameters(vap_index), &map->vap_array[0],
             &rdk_vap_info, &rdk_vap_info, false) == false)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: vap_index:%d unchanged, nothing to apply\n",
            __func__, __LINE__, vap_index);
        free(map);
        return RETURN_OK;
    }

    if (sync_repurposed_vap_bridge_members(true) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d bridge membership not released\n",
            __func__, __LINE__, vap_index);
        free(map);
        if (repurposed) {
            webconfig_hal_repurposed_vap_restore(ctrl, vap_index);
        } else {
            sync_repurposed_vap_bridge_members(false);
        }
        return RETURN_ERR;
    }

    ret = svc->update_fn(svc, map->vap_array[0].radio_index, map, &rdk_vap_info);
    free(map);
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d not repurposed, restoring hotspot\n",
            __func__, __LINE__, vap_index);
        webconfig_hal_repurposed_vap_restore(ctrl, vap_index);
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: vap_index:%d applied by the private service\n",
            __func__, __LINE__, vap_index);
        ctrl->webconfig_state |= ctrl_webconfig_state_vap_all_cfg_rsp_pending;
    }
    return ret;
}

int webconfig_hal_repurposed_vap_apply(wifi_ctrl_t *ctrl, bool enable,
    const wifi_vap_info_t *vap_config)
{
    return repurposed_vap_apply(ctrl, enable, vap_config, false);
}

static void repurposed_vap_role_settle(wifi_ctrl_t *ctrl, int vap_index, bool applied)
{
    bool repurposed = (vap_index >= 0) && isVapRepurposed(vap_index);

    if (repurposed || (applied != repurposed)) {
        sync_repurposed_vap_bridge_members(repurposed);
    }
    if (applied != repurposed) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: vap_index:%d repurposed status %d -> %d\n",
            __func__, __LINE__, vap_index, applied, repurposed);
        ctrl->webconfig_state |= (ctrl_webconfig_state_macfilter_cfg_rsp_pending |
            ctrl_webconfig_state_vap_all_cfg_rsp_pending);
    }
}

int webconfig_hal_repurposed_vap_force_apply(wifi_ctrl_t *ctrl)
{
    int vap_index = getRepurposeTargetVapIndex();
    int ret;

    if ((vap_index < 0) || !isVapRepurposed(vap_index)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: vap_index:%d does not hold the role, force apply "
            "ignored\n", __func__, __LINE__, vap_index);
        return RETURN_OK;
    }
    ret = repurposed_vap_apply(ctrl, true, NULL, true);
    if (repurposed_security_follow_role(ctrl) != RETURN_OK) {
        ret = RETURN_ERR;
    }
    repurposed_vap_role_settle(ctrl, vap_index, true);
    return ret;
}

int webconfig_hal_repurposed_vap_security_apply(wifi_ctrl_t *ctrl, bool wpa2)
{
    wifi_rfc_dml_parameters_t *rfc_param = get_wifi_db_rfc_parameters();
    wifi_security_modes_t mode = rfc_param->repurposed_vap_security_mode;
    int vap_index = getRepurposeTargetVapIndex();

    if (repurposed_vap_wpa2_get() == wpa2) {
        return RETURN_OK;
    }
    rfc_param->repurposed_vap_security_mode = wpa2 ? wifi_security_mode_wpa2_personal :
                                                     wifi_security_mode_wpa3_compatibility;
    if ((vap_index >= 0) && isVapRepurposed(vap_index) &&
        (webconfig_hal_repurposed_vap_force_apply(ctrl) != RETURN_OK)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d security %s not applied\n", __func__,
            __LINE__, vap_index, wpa2 ? "WPA2-Personal" : "WPA3-Personal-Compatibility");
        rfc_param->repurposed_vap_security_mode = mode;
        return RETURN_ERR;
    }
    get_wifidb_obj()->desc.update_rfc_config_fn(0, rfc_param);
    wifi_util_info_print(WIFI_CTRL, "%s:%d: vap_index:%d security %s persisted\n", __func__,
        __LINE__, vap_index, wpa2 ? "WPA2-Personal" : "WPA3-Personal-Compatibility");
    return RETURN_OK;
}

static int repurposed_vap_disable(wifi_ctrl_t *ctrl)
{
    int vap_index = getRepurposeTargetVapIndex();

    if ((repurposed_security_stop(ctrl) == RETURN_OK) &&
        (webconfig_hal_repurposed_vap_apply(ctrl, false, NULL) == RETURN_OK)) {
        return RETURN_OK;
    }
    wifi_util_error_print(WIFI_CTRL, "%s:%d: disable failed, the feature stays enabled\n", __func__,
        __LINE__);
    if (!isVapRepurposed(vap_index) &&
        (webconfig_hal_repurposed_vap_apply(ctrl, true, NULL) != RETURN_OK)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d role not taken again\n", __func__,
            __LINE__, vap_index);
        repurposed_security_follow_role(ctrl);
        return RETURN_ERR;
    }
    repurposed_security_set_converted(ctrl, true);
    if (repurposed_security_apply(ctrl) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: security conversion of the private vaps not "
            "restored\n", __func__, __LINE__);
    }
    return RETURN_ERR;
}

static int webconfig_hal_repurposed_vap_request_apply(wifi_ctrl_t *ctrl,
    webconfig_subdoc_decoded_data_t *data)
{
    wifi_rfc_dml_parameters_t *rfc_param = get_wifi_db_rfc_parameters();
    int vap_index = getRepurposeTargetVapIndex();
    bool enable = rfc_param->repurposed_vap_enable;
    const wifi_vap_info_t *vap_config = NULL;
    bool applied;
    int ret, array_index;

    if ((data->repurposed_vap == webconfig_repurposed_vap_unchanged) && !enable &&
        !ctrl->repurposed_security_converted && ((vap_index < 0) || !isVapRepurposed(vap_index))) {
        return RETURN_OK;
    }
    if (data->repurposed_vap != webconfig_repurposed_vap_unchanged) {
        enable = (data->repurposed_vap == webconfig_repurposed_vap_enable);
    } else if (vap_index < 0) {
        return RETURN_OK;
    }
    if ((data->repurposed_vap == webconfig_repurposed_vap_enable) && (vap_index >= 0)) {
        array_index = convert_vap_index_to_vap_array_index(&data->hal_cap.wifi_prop, vap_index);
        if (array_index < 0) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: vap_index:%d not in the request\n", __func__, __LINE__, vap_index);
            return RETURN_ERR;
        }
        vap_config = &data->radios[getRadioIndexFromAp(vap_index)].vaps.vap_map.vap_array[array_index];
    }

    applied = (vap_index >= 0) && isVapRepurposed(vap_index);
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: request:%d rfc:%d applied:%d -> enable:%d\n", __func__,
        __LINE__, data->repurposed_vap, rfc_param->repurposed_vap_enable, applied, enable);
    if ((vap_index >= 0) && !enable && rfc_param->repurposed_vap_enable) {
        ret = repurposed_vap_disable(ctrl);
    } else {
        ret = webconfig_hal_repurposed_vap_apply(ctrl, enable, vap_config);
        if (repurposed_security_follow_role(ctrl) != RETURN_OK) {
            ret = RETURN_ERR;
        }
    }
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: repurposed vap %s failed\n", __func__, __LINE__,
            enable ? "enable" : "disable");
        ret = (data->repurposed_vap == webconfig_repurposed_vap_unchanged) ? RETURN_OK : RETURN_ERR;
    } else if (enable != rfc_param->repurposed_vap_enable) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: persisting the RFC as %d\n", __func__, __LINE__,
            enable);
        rfc_param->repurposed_vap_enable = enable;
        if (get_wifidb_obj()->desc.update_rfc_config_fn(0, rfc_param) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: failed to persist the RFC\n", __func__,
                __LINE__);
        }
        if (ctrl->repurposed_request_pending && (ctrl->repurposed_request_enable == enable)) {
            notify_repurposed_vap_param(ctrl, WIFI_REPURPOSED_VAP_ENABLE, enable);
        }
    }

    repurposed_vap_role_settle(ctrl, vap_index, applied);
    publish_repurposed_vap_status(ctrl);
    return ret;
}

int publish_repurposed_vap_status(wifi_ctrl_t *ctrl)
{
    bool enabled = get_wifi_db_rfc_parameters()->repurposed_vap_enable;

    if ((getRepurposeTargetVapIndex() < 0) || (enabled == ctrl->repurposed_vap_status)) {
        return RETURN_OK;
    }
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: feature %d -> %d\n", __func__, __LINE__,
        ctrl->repurposed_vap_status, enabled);
    ctrl->repurposed_vap_status = enabled;
    return notify_repurposed_vap_param(ctrl, WIFI_REPURPOSED_VAP_STATUS, enabled);
}

static bool repurposed_vap_request_report(wifi_ctrl_t *ctrl,
    const webconfig_subdoc_decoded_data_t *data, bool applied)
{
    if (!ctrl->repurposed_request_pending ||
        (data->repurposed_vap == webconfig_repurposed_vap_unchanged) ||
        (ctrl->repurposed_request_enable !=
            (data->repurposed_vap == webconfig_repurposed_vap_enable))) {
        return false;
    }
    ctrl->repurposed_request_pending = false;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: %s request of the %s subdoc %s\n", __func__, __LINE__,
        ctrl->repurposed_request_enable ? "enable" : "disable", WIFI_REPURPOSED_VAP_SUBDOC,
        applied ? "applied" : "failed");
    repurposed_vap_request_done(ctrl->repurposed_request_enable, applied);
    return true;
}

int webconfig_hal_private_vap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int ap_index = 0;
    unsigned int num_vaps = 0;
    char *vap_name = NULL;
    char *vap_names[MAX_VAP] = { NULL };

    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++){
        ap_index = VAP_INDEX(mgr->hal_cap, index);
        if(isVapPrivate(ap_index)){
            vap_name = getVAPName(ap_index);
            vap_names[num_vaps] = vap_name;
            num_vaps++;
        }
    }
    if (ctrl->repurposed_security_converted &&
        !get_wifi_db_rfc_parameters()->repurposed_vap_enable) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d: feature reset, security conversion stopped\n",
            __func__, __LINE__);
        repurposed_security_set_converted(ctrl, false);
    }
#if defined(CONFIG_IEEE80211BE)
    update_mld_groups(data, vap_names, num_vaps, WIFI_MGR);
#endif // CONFIG_IEEE80211BE
    if (webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps) != RETURN_OK) {
        return repurposed_vap_request_report(ctrl, data, false) ? RETURN_OK : RETURN_ERR;
    }

    if (webconfig_hal_repurposed_vap_request_apply(ctrl, data) != RETURN_OK) {
        if (repurposed_vap_request_report(ctrl, data, false)) {
            return RETURN_OK;
        }
        return (data->repurposed_vap == webconfig_repurposed_vap_enable) ? RETURN_OK : RETURN_ERR;
    }
    repurposed_vap_request_report(ctrl, data, true);
    return RETURN_OK;
}

int webconfig_hal_home_vap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int ap_index = 0;
    unsigned int num_vaps = 0;
    char *vap_name = NULL;
    char *vap_names[MAX_VAP] = { NULL };

    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++){
        ap_index = VAP_INDEX(mgr->hal_cap, index);
        if(isVapXhs(ap_index)){
            vap_name = getVAPName(ap_index);
            vap_names[num_vaps] = vap_name;
            num_vaps++;
        }
    }
#if defined(CONFIG_IEEE80211BE)
    update_mld_groups(data, vap_names, num_vaps, WIFI_MGR);
#endif // CONFIG_IEEE80211BE
    return webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps);
}

int webconfig_hal_xfinity_vap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int ap_index = 0;
    unsigned int num_vaps = 0;
    char *vap_name = NULL;
    char *vap_names[MAX_VAP] = { NULL };

    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++){
        ap_index = VAP_INDEX(mgr->hal_cap, index);
        if(isVapHotspot(ap_index)){
            vap_name = getVAPName(ap_index);
            vap_names[num_vaps] = vap_name;
            num_vaps++;
        }
    }
#if defined(CONFIG_IEEE80211BE)
    update_mld_groups(data, vap_names, num_vaps, WIFI_MGR);
#endif // CONFIG_IEEE80211BE
    return webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps);
}

int webconfig_hal_lnf_vap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int ap_index = 0;
    unsigned int num_vaps = 0;
    char *vap_name = NULL;
    char *vap_names[MAX_VAP] = { NULL };

    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++){
        ap_index = VAP_INDEX(mgr->hal_cap, index);
        if(isVapLnf(ap_index)){
            vap_name = getVAPName(ap_index);
            vap_names[num_vaps] = vap_name;
            num_vaps++;
        }
    }
#if defined(CONFIG_IEEE80211BE)
    update_mld_groups(data, vap_names, num_vaps, WIFI_MGR);
#endif // CONFIG_IEEE80211BE
    return webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps);
}

int webconfig_hal_mesh_vap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int ap_index = 0;
    unsigned int num_vaps = 0;
    char *vap_name = NULL;
    char *vap_names[MAX_VAP] = { NULL };

    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++){
        ap_index = VAP_INDEX(mgr->hal_cap, index);
        if(isVapMesh(ap_index)){
            vap_name = getVAPName(ap_index);
            vap_names[num_vaps] = vap_name;
            num_vaps++;
        }
    }
#if defined(CONFIG_IEEE80211BE)
    update_mld_groups(data, vap_names, num_vaps, WIFI_MGR);
#endif // CONFIG_IEEE80211BE
    return webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps);
}

int webconfig_hal_mesh_sta_vap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int num_vaps = 0;
    unsigned int ap_index = 0;
    char *vap_name = NULL;
    char *vap_names[MAX_VAP] = { NULL };

    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++){
        ap_index = VAP_INDEX(mgr->hal_cap, index);
        if(isVapSTAMesh(ap_index)){
            vap_name = getVAPName(ap_index);
            vap_names[num_vaps] = vap_name;
            num_vaps++;
        }
    }
#if defined(CONFIG_IEEE80211BE)
    update_mld_groups(data, vap_names, num_vaps, WIFI_MGR);
#endif // CONFIG_IEEE80211BE
    return webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps);
}

int webconfig_hal_mesh_backhaul_vap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int num_vaps = 0;
    unsigned int ap_index = 0;
    char *vap_name = NULL;
    char *vap_names[MAX_VAP] = { NULL };

    wifi_mgr_t *mgr = get_wifimgr_obj();

    for (UINT index = 0; index < getTotalNumberVAPs(); index++){
        ap_index = VAP_INDEX(mgr->hal_cap, index);
        if(isVapMeshBackhaul(ap_index)){
            vap_name = getVAPName(ap_index);
            vap_names[num_vaps] = vap_name;
            num_vaps++;
        }
    }
#if defined(CONFIG_IEEE80211BE)
    update_mld_groups(data, vap_names, num_vaps, WIFI_MGR);
#endif // CONFIG_IEEE80211BE
    return webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps);
}

int webconfig_hal_multivap_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data,
    webconfig_subdoc_type_t doc_type)
{
    unsigned int num_vaps = 0;
    unsigned int scan_radio_index;
    unsigned int scan_vap_index;
    char *vap_names[MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO];
    wifi_mgr_t *mgr = get_wifimgr_obj();
    rdk_wifi_vap_map_t *mgr_vap_map = NULL;
    rdk_wifi_radio_t *scan_radio;
    int radio_index = -1;

    if (doc_type == webconfig_subdoc_type_vap_5G) {
        for (scan_radio_index = 0; scan_radio_index < getNumberRadios();
             scan_radio_index++) {
            scan_radio = &data->radios[scan_radio_index];
            for (scan_vap_index = 0; scan_vap_index < scan_radio->vaps.vap_map.num_vaps;
                 scan_vap_index++) {
                if (scan_radio->vaps.rdk_vap_array[scan_vap_index].force_apply == true) {
                    vap_names[num_vaps++] =
                        scan_radio->vaps.vap_map.vap_array[scan_vap_index].vap_name;
                }
            }
        }
        if (num_vaps != 0) {
            return webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps);
        }
    }

    switch (doc_type) {
    case webconfig_subdoc_type_vap_24G:
        radio_index = 0;
        break;
    case webconfig_subdoc_type_vap_5G:
        radio_index = 1;
        break;
    case webconfig_subdoc_type_vap_6G:
        radio_index = 2;
        break;
    default:
        // Invalid doc_type return err
        wifi_util_error_print(WIFI_MGR, "%s:%d Invalid doc_type:%d\n", __func__, __LINE__,
            doc_type);
        return RETURN_ERR;
    }

    wifi_util_dbg_print(WIFI_MGR, "%s:%d Selected Radio Index:%d for doc_type:%d\n", __func__,
        __LINE__, radio_index, doc_type);
    mgr_vap_map = &mgr->radio_config[radio_index].vaps;
    if (mgr_vap_map == NULL) {
        wifi_util_error_print(WIFI_MGR, "%s:%d Error vap_map is NULL for Radio Index:%d\n",
            __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }

    // Consider all the Vap associated with the radio_index
    for (UINT index = 0; index < mgr_vap_map->num_vaps; index++) {
        vap_names[num_vaps] = mgr_vap_map->rdk_vap_array[index].vap_name;
        num_vaps++;
    }
    if (webconfig_hal_vap_apply_by_name(ctrl, data, vap_names, num_vaps) != RETURN_OK) {
        return RETURN_ERR;
    }

    return webconfig_hal_repurposed_vap_request_apply(ctrl, data);
}

static int remove_all_mac_acl_entries_from_cache_and_db(rdk_wifi_vap_info_t *current_config)
{
    if (current_config == NULL || current_config->acl_map == NULL) {
        wifi_util_info_print(WIFI_MGR, "%s:%d: Current obj:%p is NULL\n", __func__, __LINE__, current_config);
        return RETURN_ERR;
    }
    acl_entry_t *current_acl_entry, *temp_acl_entry;
    mac_addr_str_t current_mac_str;
    char macfilterkey[128] = { 0 };

    current_acl_entry = hash_map_get_first(current_config->acl_map);
    while (current_acl_entry != NULL) {
        to_mac_str(current_acl_entry->mac, current_mac_str);
        str_tolower(current_mac_str);
        wifi_util_info_print(WIFI_MGR, "%s:%d: del mac:%s vap_index:%d\n",
            __func__, __LINE__, current_mac_str, current_config->vap_index);
        current_acl_entry = hash_map_get_next(current_config->acl_map, current_acl_entry);
        temp_acl_entry = hash_map_remove(current_config->acl_map, current_mac_str);
        if (temp_acl_entry != NULL) {
            snprintf(macfilterkey, sizeof(macfilterkey), "%s-%s", current_config->vap_name, current_mac_str);
            wifidb_update_wifi_macfilter_config(macfilterkey, temp_acl_entry, false);
            free(temp_acl_entry);
        }
    }

    return RETURN_OK;
}

void webconfig_free_decoded_acl_maps(webconfig_subdoc_decoded_data_t *decoded)
{
    unsigned int r, v;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    rdk_wifi_vap_info_t *dec_vap, *mgr_vap;

    for (r = 0; r < getNumberRadios(); r++) {
        for (v = 0; v < getNumberVAPsPerRadio(r); v++) {
            dec_vap = &decoded->radios[r].vaps.rdk_vap_array[v];
            mgr_vap = &mgr->radio_config[r].vaps.rdk_vap_array[v];
            if (dec_vap->acl_map != NULL && dec_vap->acl_map != mgr_vap->acl_map) {
                hash_map_destroy(dec_vap->acl_map);
            }
            dec_vap->acl_map = NULL;
        }
    }
}

static int webconfig_repurposed_vap_acl_fold(webconfig_subdoc_decoded_data_t *data)
{
    wifi_mgr_t *mgr = get_wifimgr_obj();
    int vap_index = getRepurposeTargetVapIndex();
    rdk_wifi_vap_info_t *new_config, *current_config, *new_private, *current_private;
    acl_entry_t *acl_entry, *private_acl_entry;
    hash_map_t *acl_map;
    mac_addr_str_t mac_str;
    char *vap_name, *private_vap_name;
    int radio_index, array_index, private_radio_index, private_array_index;

    if ((vap_index < 0) || (isVapRepurposed(vap_index) == false)) {
        return RETURN_OK;
    }
    vap_name = getVAPName(vap_index);
    private_vap_name = getVAPName(getPrivateApFromRadioIndex(getRadioIndexFromAp(vap_index)));
    radio_index = convert_vap_name_to_radio_array_index(&mgr->hal_cap.wifi_prop, vap_name);
    array_index = convert_vap_name_to_array_index(&mgr->hal_cap.wifi_prop, vap_name);
    private_radio_index = convert_vap_name_to_radio_array_index(&mgr->hal_cap.wifi_prop, private_vap_name);
    private_array_index = convert_vap_name_to_array_index(&mgr->hal_cap.wifi_prop, private_vap_name);
    current_config = get_wifidb_rdk_vap_info(vap_index);
    current_private = get_wifidb_rdk_vap_info(convert_vap_name_to_index(&mgr->hal_cap.wifi_prop,
        private_vap_name));
    if ((radio_index < 0) || (array_index < 0) || (private_radio_index < 0) || (private_array_index < 0) ||
        (current_config == NULL) || (current_private == NULL)) {
        return RETURN_OK;
    }
    new_config = &data->radios[radio_index].vaps.rdk_vap_array[array_index];
    new_private = &data->radios[private_radio_index].vaps.rdk_vap_array[private_array_index];
    if (new_config->acl_map == current_config->acl_map) {
        return RETURN_OK;
    }

    if ((new_private->acl_map == current_private->acl_map) || (new_private->acl_map == NULL)) {
        if ((acl_map = hash_map_create()) == NULL) {
            return RETURN_ERR;
        }
        private_acl_entry = (new_private->acl_map == NULL) ? NULL : hash_map_get_first(new_private->acl_map);
        while (private_acl_entry != NULL) {
            if ((acl_entry = (acl_entry_t *)malloc(sizeof(acl_entry_t))) == NULL) {
                hash_map_destroy(acl_map);
                return RETURN_ERR;
            }
            memcpy(acl_entry, private_acl_entry, sizeof(acl_entry_t));
            to_mac_str(acl_entry->mac, mac_str);
            str_tolower(mac_str);
            hash_map_put(acl_map, strdup(mac_str), acl_entry);
            private_acl_entry = hash_map_get_next(new_private->acl_map, private_acl_entry);
        }
        new_private->acl_map = acl_map;
    }

    acl_entry = (current_config->acl_map == NULL) ? NULL : hash_map_get_first(current_config->acl_map);
    while (acl_entry != NULL) {
        to_mac_str(acl_entry->mac, mac_str);
        str_tolower(mac_str);
        if ((new_config->acl_map == NULL) || (hash_map_get(new_config->acl_map, mac_str) == NULL)) {
            wifi_util_info_print(WIFI_MGR, "%s:%d: del mac:%s from %s\n", __func__, __LINE__,
                mac_str, private_vap_name);
            free(hash_map_remove(new_private->acl_map, mac_str));
        }
        acl_entry = hash_map_get_next(current_config->acl_map, acl_entry);
    }

    acl_entry = (new_config->acl_map == NULL) ? NULL : hash_map_get_first(new_config->acl_map);
    while (acl_entry != NULL) {
        to_mac_str(acl_entry->mac, mac_str);
        str_tolower(mac_str);
        private_acl_entry = (current_config->acl_map == NULL) ? NULL : hash_map_get(current_config->acl_map, mac_str);
        if ((private_acl_entry == NULL) ||
            (strncmp(private_acl_entry->device_name, acl_entry->device_name, sizeof(acl_entry->device_name)) != 0)) {
            wifi_util_info_print(WIFI_MGR, "%s:%d: add mac:%s to %s\n", __func__, __LINE__, mac_str, private_vap_name);
            if ((private_acl_entry = hash_map_get(new_private->acl_map, mac_str)) != NULL) {
                memcpy(private_acl_entry, acl_entry, sizeof(acl_entry_t));
            } else if ((private_acl_entry = (acl_entry_t *)malloc(sizeof(acl_entry_t))) != NULL) {
                memcpy(private_acl_entry, acl_entry, sizeof(acl_entry_t));
                hash_map_put(new_private->acl_map, strdup(mac_str), private_acl_entry);
            } else {
                return RETURN_ERR;
            }
        }
        acl_entry = hash_map_get_next(new_config->acl_map, acl_entry);
    }

    return RETURN_OK;
}

int webconfig_hal_mac_filter_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data, webconfig_subdoc_type_t subdoc_type)
{
    unsigned int radio_index, vap_index;
    rdk_wifi_vap_info_t *new_config = NULL, *current_config = NULL;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    acl_entry_t *new_acl_entry, *temp_acl_entry, *current_acl_entry;
    mac_addr_str_t current_mac_str;

    mac_addr_str_t new_mac_str;
    int ret = RETURN_OK;
    int repurposed_vap_index;
    char macfilterkey[128];

    memset(macfilterkey, 0, sizeof(macfilterkey));

    if ((subdoc_type == webconfig_subdoc_type_mac_filter) &&
        (webconfig_repurposed_vap_acl_fold(data) != RETURN_OK)) {
        wifi_util_error_print(WIFI_MGR, "%s:%d: repurposed vap mac filter not applied\n", __func__,
            __LINE__);
        ret = RETURN_ERR;
    }

    //Apply the MacFilter Data
    for(radio_index = 0; radio_index < getNumberRadios(); radio_index++) {
        for (vap_index = 0; vap_index < getNumberVAPsPerRadio(radio_index); vap_index++) {
            new_config = &data->radios[radio_index].vaps.rdk_vap_array[vap_index];
            current_config = &mgr->radio_config[radio_index].vaps.rdk_vap_array[vap_index];

            if (new_config == NULL || current_config == NULL) {
                wifi_util_error_print(WIFI_MGR,"%s %d NULL pointer \n", __func__, __LINE__);
                return RETURN_ERR;
            }

            if (new_config->acl_map == current_config->acl_map) {
                wifi_util_dbg_print(WIFI_MGR,"%s %d Same data %d, skipping \n", __func__, __LINE__, vap_index);
                continue;
            }

            if (isVapRepurposed(current_config->vap_index)) {
                continue;
            }

            if ((subdoc_type == webconfig_subdoc_type_mesh) && (isVapMeshBackhaul(data->radios[radio_index].vaps.rdk_vap_array[vap_index].vap_index)) == FALSE) {
                continue;
            }

            if ((subdoc_type != webconfig_subdoc_type_mac_filter) &&
                isVapHotspot(data->radios[radio_index].vaps.rdk_vap_array[vap_index].vap_index)) {
                continue;
            }

            if(current_config->is_mac_filter_initialized == true)  {
                if (current_config->acl_map != NULL) {
                    current_acl_entry = hash_map_get_first(current_config->acl_map);
                    while (current_acl_entry != NULL) {
                        to_mac_str(current_acl_entry->mac, current_mac_str);
                        str_tolower(current_mac_str);
                        if ((new_config->acl_map == NULL) || (hash_map_get(new_config->acl_map, current_mac_str) == NULL)) {
                            wifi_util_info_print(WIFI_MGR, "%s:%d: calling wifi_delApAclDevice for mac %s vap_index %d\n", __func__, __LINE__, current_mac_str, current_config->vap_index);
#ifdef NL80211_ACL
                        if (wifi_hal_delApAclDevice(current_config->vap_index, current_mac_str) != RETURN_OK) {
#else
                            if (wifi_delApAclDevice(current_config->vap_index, current_mac_str) != RETURN_OK) {
#endif
                                wifi_util_error_print(WIFI_MGR, "%s:%d: wifi_delApAclDevice failed. vap_index %d, mac %s \n",
                                        __func__, __LINE__, vap_index, current_mac_str);
                                ret = RETURN_ERR;
                                current_acl_entry = hash_map_get_next(current_config->acl_map, current_acl_entry);
                            } else {
                                current_acl_entry = hash_map_get_next(current_config->acl_map, current_acl_entry);
                                temp_acl_entry = hash_map_remove(current_config->acl_map, current_mac_str);
                                if (temp_acl_entry != NULL) {
                                    snprintf(macfilterkey, sizeof(macfilterkey), "%s-%s", current_config->vap_name, current_mac_str);

                                    wifidb_update_wifi_macfilter_config(macfilterkey, temp_acl_entry, false);
                                    free(temp_acl_entry);
                                }
                            }
                        } else {
                            current_acl_entry = hash_map_get_next(current_config->acl_map, current_acl_entry);
                        }
                    }
                }
            } else {
#ifdef NL80211_ACL
                wifi_hal_delApAclDevices(current_config->vap_index);
#else
        wifi_delApAclDevices(current_config->vap_index);
#endif
                wifi_util_info_print(WIFI_MGR, "%s:%d: remove all mac acl entries"
                    " from cache and db vap_index:%d\n", __func__, __LINE__, vap_index);
                remove_all_mac_acl_entries_from_cache_and_db(current_config);
                current_config->is_mac_filter_initialized = true;
            }

            if (new_config->acl_map != NULL) {
                new_acl_entry = hash_map_get_first(new_config->acl_map);
                while (new_acl_entry != NULL) {
                    to_mac_str(new_acl_entry->mac, new_mac_str);
                    str_tolower(new_mac_str);
                    acl_entry_t *check_acl_entry = hash_map_get(current_config->acl_map, new_mac_str);
                    if (check_acl_entry == NULL) { //mac is in new_config but not in running config need to update HAL
                        wifi_util_info_print(WIFI_MGR, "%s:%d: calling wifi_addApAclDevice for mac %s vap_index %d\n", __func__, __LINE__, new_mac_str, current_config->vap_index);
#ifdef NL80211_ACL
                        if (wifi_hal_addApAclDevice(current_config->vap_index, new_mac_str) != RETURN_OK) {
#else
                        if (wifi_addApAclDevice(current_config->vap_index, new_mac_str) != RETURN_OK) {
#endif
                            wifi_util_error_print(WIFI_MGR, "%s:%d: wifi_addApAclDevice failed. vap_index %d, MAC %s \n",
                                    __func__, __LINE__, vap_index, new_mac_str);
                            ret = RETURN_ERR;
                        }

                        temp_acl_entry = (acl_entry_t *)malloc(sizeof(acl_entry_t));
                        memset(temp_acl_entry, 0, (sizeof(acl_entry_t)));
                        memcpy(temp_acl_entry, new_acl_entry, sizeof(acl_entry_t));

                        hash_map_put(current_config->acl_map,strdup(new_mac_str),temp_acl_entry);
                        snprintf(macfilterkey, sizeof(macfilterkey), "%s-%s", current_config->vap_name, new_mac_str);

                        wifidb_update_wifi_macfilter_config(macfilterkey, temp_acl_entry, true);
                    } else {
                        if (strncmp(check_acl_entry->device_name, new_acl_entry->device_name, sizeof(check_acl_entry->device_name)-1) != 0) {
                            snprintf(check_acl_entry->device_name, sizeof(check_acl_entry->device_name), "%s", new_acl_entry->device_name);
                            snprintf(macfilterkey, sizeof(macfilterkey), "%s-%s", current_config->vap_name, new_mac_str);

                            wifidb_update_wifi_macfilter_config(macfilterkey, check_acl_entry, true);
                        }
                    }
                    new_acl_entry = hash_map_get_next(new_config->acl_map, new_acl_entry);
                }
            }
        }
    }

    repurposed_vap_index = getRepurposeTargetVapIndex();
    if ((repurposed_vap_index >= 0) && isVapRepurposed(repurposed_vap_index) &&
        (sync_repurposed_vap_acl(repurposed_vap_index, true) != RETURN_OK)) {
        ret = RETURN_ERR;
    }

    /* Free all decoded ACL maps that are not aliased to the mgr's live cache */
    webconfig_free_decoded_acl_maps(data);
    return ret;
}

bool is_csa_sched_timer_trigger(const wifi_radio_operationParam_t *old_radio_cfg, const wifi_radio_operationParam_t *new_radio_cfg)
{
    if (new_radio_cfg->enable && ((old_radio_cfg->channel != new_radio_cfg->channel) ||
            (old_radio_cfg->channelWidth != new_radio_cfg->channelWidth))) {
        return true;
    }
    return false;
}

bool is_radio_feat_config_changed(rdk_wifi_radio_t *old, rdk_wifi_radio_t *new)
{
    if (IS_CHANGED(old->feature.OffChanTscanInMsec, new->feature.OffChanTscanInMsec)
        || (IS_CHANGED(old->feature.OffChanNscanInSec, new->feature.OffChanNscanInSec))
        || (IS_CHANGED(old->feature.OffChanTidleInSec, new->feature.OffChanTidleInSec))) {
        return true;
    } else {
        return false;
    }
}

static bool is_radio_param_config_changed(wifi_radio_operationParam_t *old , wifi_radio_operationParam_t *new)
{
    // Compare only which are changed from Wifi_Radio_Config
    new->operatingClass = old->operatingClass;

    if (IS_CHANGED(old->enable,new->enable)) return true;
    if (IS_CHANGED(old->band,new->band)) return true;
    if (IS_CHANGED(old->autoChannelEnabled,new->autoChannelEnabled)) return true;
    if (IS_CHANGED(old->channel,new->channel)) return true;
    if (IS_CHANGED(old->numSecondaryChannels,new->numSecondaryChannels)) return true;
    if (IS_CHANGED(old->channelWidth,new->channelWidth)) return true;
    if (IS_CHANGED(old->variant,new->variant)) return true;
    if (IS_CHANGED(old->csa_beacon_count,new->csa_beacon_count)) return true;
    if (IS_CHANGED(old->countryCode,new->countryCode)) return true;
    if (IS_CHANGED(old->operatingEnvironment,new->operatingEnvironment)) return true;
    if (IS_CHANGED(old->DCSEnabled,new->DCSEnabled)) return true;
    if (IS_CHANGED(old->DfsEnabled,new->DfsEnabled)) return true;
    if (IS_CHANGED(old->dtimPeriod,new->dtimPeriod)) return true;
    if (IS_CHANGED(old->beaconInterval,new->beaconInterval)) return true;
    if (IS_CHANGED(old->operatingClass,new->operatingClass)) return true;
    if (IS_CHANGED(old->basicDataTransmitRates,new->basicDataTransmitRates)) return true;
    if (IS_CHANGED(old->operationalDataTransmitRates,new->operationalDataTransmitRates)) return true;
    if (IS_CHANGED(old->fragmentationThreshold,new->fragmentationThreshold)) return true;
    if (IS_CHANGED(old->guardInterval,new->guardInterval)) return true;
    if (IS_CHANGED(old->transmitPower,new->transmitPower)) return true;
    if (IS_CHANGED(old->rtsThreshold,new->rtsThreshold)) return true;
    if (IS_CHANGED(old->factoryResetSsid,new->factoryResetSsid)) return true;
    if (IS_CHANGED(old->radioStatsMeasuringRate,new->radioStatsMeasuringRate)) return true;
    if (IS_CHANGED(old->radioStatsMeasuringInterval,new->radioStatsMeasuringInterval)) return true;
    if (IS_CHANGED(old->ctsProtection,new->ctsProtection)) return true;
    if (IS_CHANGED(old->obssCoex,new->obssCoex)) return true;
    if (IS_CHANGED(old->stbcEnable,new->stbcEnable)) return true;
    if (IS_CHANGED(old->greenFieldEnable,new->greenFieldEnable)) return true;
    if (IS_CHANGED(old->userControl,new->userControl)) return true;
    if (IS_CHANGED(old->adminControl,new->adminControl)) return true;
    if (IS_CHANGED(old->chanUtilThreshold,new->chanUtilThreshold)) return true;
    if (IS_CHANGED(old->chanUtilSelfHealEnable,new->chanUtilSelfHealEnable)) return true;
    if (IS_CHANGED(old->variant,new->variant)) return true;
    if (IS_CHANGED(old->EcoPowerDown,new->EcoPowerDown)) return true;
    if (IS_CHANGED(old->DFSTimer, new->DFSTimer)) return true;
    for (int i = 0; i < MAX_AMSDU_TID; ++i)
    {
        if (IS_CHANGED(old->amsduTid[i], new->amsduTid[i])) return true;
    }

    return false;
}

#if defined(FEATURE_SUPPORT_ECOPOWERDOWN)
#define ECOMODE_COMPLETE_MARKER_FILE "/tmp/ecomode_operation_done"
#define MAX_RETRY_VALUE 15
void ecomode_telemetry_update_and_reboot(unsigned int index, bool active)
{
    CHAR eventName[32] = {0};

    snprintf(eventName, sizeof(eventName), "WIFI_RADIO_%d_ECOPOWERMODE", index + 1);
    get_stubs_descriptor()->t2_event_s_fn(eventName, active ? "Active" : "Inactive");
    wifi_util_dbg_print(WIFI_WEBCONFIG,"%s: EcoPowerDown telemetry: %s %s uploaded for Radio %d\n", __FUNCTION__, eventName, active ? "Active" : "Inactive", index + 1);
#if defined(DISABLE_ECO_REBOOT)
    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s: EcoPowerDown telemetry: Restarting OneWiFi to apply EcoMode. \n", __FUNCTION__);
    /**
     * The ECOMode operation in the lower layer stack typically takes approximately 10-12 seconds to
     * complete. This ensures the OneWiFi service is restarted once the EDPD operation is finished.
     */
    int max_retries = MAX_RETRY_VALUE;
    int attempt = 0;

    while (attempt < max_retries) {
        if (access(ECOMODE_COMPLETE_MARKER_FILE, F_OK) == 0) {
            /* EcoMode operation completed. */
            break;
        } else {
            sleep(1);
        }
        attempt++;
    }
    system("systemctl restart onewifi.service");
#else
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    scheduler_add_timer_task(ctrl->sched, TRUE, NULL, reboot_device, ctrl, 0, 1, TRUE);
#endif
}
#endif // defined(FEATURE_SUPPORT_ECOPOWERDOWN)


void radio_param_config_changed_event_logging(wifi_radio_operationParam_t *old , wifi_radio_operationParam_t *new,char name[16])
{
    if(IS_CHANGED(old->enable,new->enable))
    {
        OneWifiEventTrace(("RDK_LOG_NOTICE, Wifi radio %s is set to %s\n",name,((new->enable==1)?"UP":"DOWN")));
    }
}

static int check_and_reset_channel_change(void *arg)
{
    int radio_index = (int)(intptr_t)arg;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    wifi_util_dbg_print(WIFI_MON, "%s: Running for radio %d\n", __func__, radio_index);

    if (mgr == NULL) {
        wifi_util_error_print(WIFI_MON, "%s: wifi_mgr_t is NULL\n", __func__);
        return RETURN_ERR;
    }

    bool channel_change_in_progress = false;
    pthread_mutex_lock(&mgr->data_cache_lock);
    channel_change_in_progress = mgr->channel_change_in_progress[radio_index];
    if (channel_change_in_progress == true) {
        mgr->channel_change_in_progress[radio_index] = false;
    }
    pthread_mutex_unlock(&mgr->data_cache_lock);

    if (channel_change_in_progress == true) {
        wifi_util_dbg_print(WIFI_MON,
            "%s: Channel change still in progress after 5s. Resetting flag and restarting scan.\n",
            __func__);
    }

    return RETURN_OK;
}

#if defined(CONFIG_IEEE80211BE)
/* A radio's BE-variant or enable transition affects MLO eligibility. */
static bool is_radio_mlo_trigger_changed(wifi_radio_operationParam_t *old_p,
    wifi_radio_operationParam_t *new_p)
{
    bool old_be = (old_p->variant & WIFI_80211_VARIANT_BE) != 0;
    bool new_be = (new_p->variant & WIFI_80211_VARIANT_BE) != 0;
    bool old_enabled = old_p->enable && !old_p->EcoPowerDown;
    bool new_enabled = new_p->enable && !new_p->EcoPowerDown;

    return (old_enabled != new_enabled) || (old_be != new_be);
}

/* Re-encode the current mgr VAP config for one subdoc type and re-inject it
 * into the ctrl queue. The standard decode -> webconfig_hal_*_vap_apply path
 * calls update_mld_groups(data, ...) itself, so MLO is re-resolved against the
 * new radio state. */
static void reinject_vap_subdoc(wifi_ctrl_t *ctrl, webconfig_subdoc_type_t subdoc_type)
{
    webconfig_subdoc_data_t *data;
    char *str;

    data = calloc(1, sizeof(*data));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: alloc failed\n", __func__, __LINE__);
        return;
    }

    webconfig_init_subdoc_data(data);

    if (webconfig_encode(&ctrl->webconfig, data, subdoc_type) == webconfig_error_none) {
        str = data->u.encoded.raw;
        push_event_to_ctrl_queue(str, strlen(str), wifi_event_type_webconfig,
            wifi_event_webconfig_set_data, NULL);
        wifi_util_info_print(WIFI_CTRL, "%s:%d: re-injected VAP subdoc type %d for MLO reconfig\n",
            __func__, __LINE__, subdoc_type);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: encode failed for subdoc type %d\n", __func__,
            __LINE__, subdoc_type);
    }

    webconfig_data_free(data);
    free(data);
}

static int mlo_fronthaul_subdoc_for_vap(unsigned int vap_index, webconfig_subdoc_type_t *out)
{
    if (isVapPrivate(vap_index)) {
        *out = webconfig_subdoc_type_private;
    } else if (isVapXhs(vap_index)) {
        *out = webconfig_subdoc_type_home;
    } else if (isVapHotspot(vap_index) || isVapHotspotSecure(vap_index)) {
        *out = webconfig_subdoc_type_xfinity;
    } else if (isVapLnf(vap_index)) {
        *out = webconfig_subdoc_type_lnf;
    } else if (isVapMeshBackhaul(vap_index)) {
        *out = webconfig_subdoc_type_mesh_backhaul;
    } else {
        return -1;
    }
    return 0;
}

/* Triggered when a radio's BE-variant or enable state changes. Re-applies the
 * relevant VAP subdocs so MLO eligibility is recomputed inside the normal
 * apply pipeline. Only VAPs on the changed radios (radio_bitmap) that actually
 * carry MLD config are considered, and only their subdoc types are re-injected.
 * If nothing qualifies, no work is done. */
static void trigger_mlo_vap_reconfiguration(wifi_ctrl_t *ctrl, unsigned int radio_bitmap)
{
    uint64_t subdoc_mask = 0;
    unsigned int r_idx, k;

    for (r_idx = 0; r_idx < getNumberRadios(); r_idx++) {
        wifi_vap_info_map_t *vap_map;

        /* Only radios whose BE/enable actually changed affect MLO groups. */
        if ((radio_bitmap & (1u << r_idx)) == 0) {
            continue;
        }

        vap_map = get_wifidb_vap_map(r_idx);
        if (vap_map == NULL) {
            continue;
        }

        for (k = 0; k < vap_map->num_vaps; k++) {
            wifi_vap_info_t *vap = &vap_map->vap_array[k];
            wifi_mld_common_info_t *mld_conf = NULL;
            webconfig_subdoc_type_t subdoc;

            if (isVapSTAMesh(vap->vap_index)) {
                continue;
            }

            if (mlo_fronthaul_subdoc_for_vap(vap->vap_index, &subdoc) != 0) {
                continue;
            }

            mld_conf = &vap->u.bss_info.mld_info.common_info;

            /* Only VAPs with valid MLD config participate in MLO. */
            if (mld_conf->mld_id >= MLD_UNIT_COUNT) {
                continue;
            }
#ifndef CONFIG_GENERIC_MLO
            if (mld_conf->mld_link_id >= MAX_NUM_MLD_LINKS) {
                continue;
            }
#endif

            subdoc_mask |= (1ull << subdoc);
        }
    }

    if (subdoc_mask == 0) {
        wifi_util_info_print(WIFI_CTRL,
            "%s:%d: no MLO-configured VAPs on changed radios, skipping MLO reconfig\n",
            __func__, __LINE__);
        return;
    }

    while (subdoc_mask != 0) {
        unsigned int subdoc = (unsigned int)__builtin_ctzll(subdoc_mask);
        subdoc_mask &= ~(1ull << subdoc);
        reinject_vap_subdoc(ctrl, (webconfig_subdoc_type_t)subdoc);
    }
}
#endif /* CONFIG_IEEE80211BE */

int webconfig_hal_radio_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data)
{
    unsigned int i, j;
    rdk_wifi_radio_t *radio_data, *mgr_radio_data;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    bool found_radio_index = false;
    int ret;
    int is_changed = 0;
    bool is_radio_6g_modified = false;
    vap_svc_t *pub_svc = NULL;
#if defined(CONFIG_IEEE80211BE)
    unsigned int mlo_changed_radio_bitmap = 0;
#endif
#if defined(FEATURE_SUPPORT_ECOPOWERDOWN)
    bool old_ecomode = false;
    bool new_ecomode = false;
    webconfig_subdoc_type_t doc_type;
#endif
    // apply the radio and vap data
    for (i = 0; i < getNumberRadios(); i++) {
        radio_data = &data->radios[i];

        for (j = 0; j < getNumberRadios(); j++) {
            mgr_radio_data = &mgr->radio_config[j];
            if (mgr_radio_data->vaps.radio_index == radio_data->vaps.radio_index) {
                found_radio_index = true;
                break;
            }
        }

        if (found_radio_index == false) {
            continue;
        }

        found_radio_index = false;

        // channel_change_flag
        if (IS_CHANGED(radio_data->oper.channel, mgr_radio_data->oper.channel)) {
            pthread_mutex_lock(&mgr->data_cache_lock);
            mgr->channel_change_in_progress[radio_data->vaps.radio_index] = true;
            pthread_mutex_unlock(&mgr->data_cache_lock);
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: channel_mismatch[%d] set to true\n", __func__,
                __LINE__, radio_data->vaps.radio_index);
            scheduler_add_timer_task(ctrl->sched, false, NULL, check_and_reset_channel_change,
                (void *)(intptr_t)radio_data->vaps.radio_index, 5000, 1, false);
        }

        if (is_radio_band_5G(radio_data->oper.band) && is_radio_feat_config_changed(mgr_radio_data, radio_data))
        {
            //Not required currently for 2.4GHz, can be added later for 5GH and 6G after support is added
            is_changed = 1;
            wifi_util_dbg_print(WIFI_MGR,"%s:%d Tscan:%lu, Nscan:%lu, Tidle:%lu \n",__func__,__LINE__,radio_data->feature.OffChanTscanInMsec, radio_data->feature.OffChanNscanInSec, radio_data->feature.OffChanTidleInSec);
        }

        if ((is_radio_param_config_changed(&mgr_radio_data->oper, &radio_data->oper) == true)) {
            // radio data changed apply
            is_changed = 1;
#if defined(CONFIG_IEEE80211BE)
            /* Capture BE/enable transition before mgr cache is overwritten below. */
            if (is_radio_mlo_trigger_changed(&mgr_radio_data->oper, &radio_data->oper)) {
                mlo_changed_radio_bitmap |= (1u << mgr_radio_data->vaps.radio_index);
            }
#endif // CONFIG_IEEE80211BE
            if (IS_CHANGED(mgr_radio_data->oper.enable,radio_data->oper.enable) &&
                is_6g_supported_device(&mgr->hal_cap.wifi_prop)) {
                wifi_util_info_print(WIFI_MGR,"Radio enable field is modified from mgr_radio_data->oper->enable=%d and radio_data->oper->enable=%d\n",
                    mgr_radio_data->oper.enable,radio_data->oper.enable);
                is_radio_6g_modified =  true;
            }
            wifi_util_info_print(WIFI_MGR, "%s:%d: Change detected in received radio config, applying new configuration for radio: %s\n",
                            __func__, __LINE__, radio_data->name);
            radio_param_config_changed_event_logging(&mgr_radio_data->oper,&radio_data->oper,radio_data->name);
            print_wifi_hal_radio_data(WIFI_WEBCONFIG, "old", i, &mgr_radio_data->oper);
            print_wifi_hal_radio_data(WIFI_WEBCONFIG, "New", i, &radio_data->oper);

// Optimizer will try to change, channel on current STA along with parent change, So it shouldn't skip for pods. 
            if (ctrl->network_mode == rdk_dev_mode_type_ext) {
                vap_svc_t *ext_svc;
                ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
                if (ext_svc != NULL) {
                    vap_svc_ext_t *ext;
                    ext = &ext_svc->u.ext;
                    unsigned int connected_radio_index = 0;
                    connected_radio_index = get_radio_index_for_vap_index(ext_svc->prop, ext->connected_vap_index);
                    if ((ext->conn_state == connection_state_connected) && (connected_radio_index == mgr_radio_data->vaps.radio_index) && (mgr_radio_data->oper.channel != radio_data->oper.channel)) {
                        start_wifi_sched_timer(mgr_radio_data->vaps.radio_index, ctrl, wifi_csa_sched);
                        ext_svc->event_fn(ext_svc, wifi_event_type_webconfig, wifi_event_webconfig_set_data, vap_svc_event_none, &radio_data->oper);
                        // driver does not change channel in STA connected state therefore skip
                        // wifi_hal_setRadioOperatingParameters and update channel on disconnection/CSA
                        continue;
                    }
                }
            }
#if defined(FEATURE_SUPPORT_ECOPOWERDOWN)
            // Save the ECO mode state before update to the DB
            old_ecomode = mgr_radio_data->oper.EcoPowerDown;
            new_ecomode = radio_data->oper.EcoPowerDown;
            if (old_ecomode != new_ecomode ) {
                radio_data->oper.enable = ((new_ecomode) ? false : true);
                wifi_util_info_print(WIFI_MGR, "%s:%d:Changing radio enable status:radio_data->oper.enable= %d\n",__func__,__LINE__, radio_data->oper.enable);
            }
#endif // defined(FEATURE_SUPPORT_ECOPOWERDOWN)
            wifi_util_dbg_print(WIFI_WEBCONFIG,"[%s]:WIFI RFC OW CORE THREAD DISABLED \r\n",__FUNCTION__);

            if (wifi_radio_operationParam_validation(&mgr->hal_cap, &radio_data->oper) !=
                RETURN_OK) {
                wifi_util_error_print(WIFI_MGR, "%s:%d: failed to validate %s parameters\n",
                    __func__, __LINE__, radio_data->name);
                return RETURN_ERR;
            }

            ret = wifi_hal_setRadioOperatingParameters(mgr_radio_data->vaps.radio_index, &radio_data->oper);

            if (ret != RETURN_OK) {
                wifi_util_error_print(WIFI_MGR, "%s:%d: failed to apply\n", __func__, __LINE__);
                ctrl->webconfig_state |= ctrl_webconfig_state_radio_cfg_rsp_pending;
                return RETURN_ERR;
            }

            start_wifi_sched_timer(mgr_radio_data->vaps.radio_index, ctrl, wifi_radio_sched);

            if (is_csa_sched_timer_trigger(&mgr_radio_data->oper, &radio_data->oper) == true) {
                start_wifi_sched_timer(mgr_radio_data->vaps.radio_index, ctrl, wifi_csa_sched);
            }
        }

        if (is_changed) {

// write the value to database
#ifndef LINUX_VM_PORT
            wifidb_update_wifi_radio_config(mgr_radio_data->vaps.radio_index, &radio_data->oper, &radio_data->feature);
#else
            // Update the cache in case of Linux targets
            memcpy(&mgr_radio_data->oper, &radio_data->oper, sizeof(wifi_radio_operationParam_t));
#endif

#if defined(FEATURE_SUPPORT_ECOPOWERDOWN)
            //Upload the telemetry marker and reboot the device
            //only if there is a change in the DM Device.WiFi.Radio.{i}.X_RDK_EcoPowerDown
            wifi_util_info_print(WIFI_MGR, "%s:%d: oldEco = %d  newEco = %d\n", __func__, __LINE__, old_ecomode, new_ecomode);
            if (old_ecomode != new_ecomode) {
                pthread_mutex_lock(&mgr->data_cache_lock);
                memcpy(&mgr_radio_data->oper, &radio_data->oper, sizeof(wifi_radio_operationParam_t));
                pthread_mutex_unlock(&mgr->data_cache_lock);
                if (mgr_radio_data->oper.band == WIFI_FREQUENCY_2_4_BAND) {
                    doc_type = webconfig_subdoc_type_radio_24G;
                } else if (mgr_radio_data->oper.band == WIFI_FREQUENCY_5_BAND) {
                    doc_type = webconfig_subdoc_type_radio_5G;
                } else if (mgr_radio_data->oper.band == WIFI_FREQUENCY_6_BAND) {
                    doc_type = webconfig_subdoc_type_radio_6G;
                } else {
                    doc_type = webconfig_subdoc_type_radio;
                }
                webconfig_send_radio_subdoc_status(ctrl, doc_type);
                // write the value to database and reboot
                ecomode_telemetry_update_and_reboot(i, new_ecomode);
            }
#endif // defined(FEATURE_SUPPORT_ECOPOWERDOWN)
            if (is_radio_6g_modified) {
                pub_svc = get_svc_by_type(ctrl, vap_svc_type_public);
                if (pub_svc->event_fn != NULL) {
                    pub_svc->event_fn(pub_svc, wifi_event_type_command, wifi_event_type_xfinity_rrm,
                       vap_svc_event_none,NULL);
                }
            }
        } else {
            wifi_util_info_print(WIFI_MGR, "%s:%d: Received radio config for radio %u is same, not applying\n", __func__, __LINE__, mgr_radio_data->vaps.radio_index);
        }
    }

#if defined(CONFIG_IEEE80211BE)
    if (mlo_changed_radio_bitmap != 0) {
        trigger_mlo_vap_reconfiguration(ctrl, mlo_changed_radio_bitmap);
    }
#endif // CONFIG_IEEE80211BE
    return RETURN_OK;
}

int webconfig_hal_single_radio_apply(wifi_ctrl_t *ctrl, webconfig_subdoc_decoded_data_t *data,
    webconfig_subdoc_type_t doc_type)
{
    unsigned int j;
    rdk_wifi_radio_t *radio_data, *mgr_radio_data;
    wifi_mgr_t *mgr = get_wifimgr_obj();
    bool found_radio_index = false;
    int ret;
    int is_changed = 0;
    bool is_radio_6g_modified = false;
    vap_svc_t *pub_svc = NULL;
#if defined(CONFIG_IEEE80211BE)
    unsigned int mlo_changed_radio_bitmap = 0;
#endif // CONFIG_IEEE80211BE
#if defined(FEATURE_SUPPORT_ECOPOWERDOWN)
    bool old_ecomode = false;
    bool new_ecomode = false;
#endif
    int radio_index = -1;

    switch (doc_type) {
    case webconfig_subdoc_type_radio_24G:
        radio_index = 0;
        break;
    case webconfig_subdoc_type_radio_5G:
        radio_index = 1;
        break;
    case webconfig_subdoc_type_radio_6G:
        radio_index = 2;
        break;
    default:
        // Invalid doc_type return err
        wifi_util_error_print(WIFI_MGR, "%s:%d Invalid doc_type:%d\n", __func__, __LINE__,
            doc_type);
        return RETURN_ERR;
    }

    wifi_util_dbg_print(WIFI_MGR, "%s:%d Selected Radio Index:%d for doc_type:%d\n", __func__,
        __LINE__, radio_index, doc_type);

    // apply the radio and vap data
    radio_data = &data->radios[radio_index];

    for (j = 0; j < getNumberRadios(); j++) {
        mgr_radio_data = &mgr->radio_config[j];
        if (mgr_radio_data->vaps.radio_index == radio_data->vaps.radio_index) {
            found_radio_index = true;
            break;
        }
    }

    if (found_radio_index == false) {
        wifi_util_error_print(WIFI_MGR, "%s:%d Radio with index:%d for doc_type:%d not found\n",
            __func__, __LINE__, radio_index, doc_type);
        return RETURN_ERR;
    }

    if (is_radio_band_5G(radio_data->oper.band) &&
        is_radio_feat_config_changed(mgr_radio_data, radio_data)) {
        // Not required currently for 2.4GHz, can be added later for 5GH and 6G after support is
        // added
        is_changed = 1;
        wifi_util_dbg_print(WIFI_MGR, "%s:%d Tscan:%lu, Nscan:%lu, Tidle:%lu \n", __func__,
            __LINE__, radio_data->feature.OffChanTscanInMsec, radio_data->feature.OffChanNscanInSec,
            radio_data->feature.OffChanTidleInSec);
    }

    if ((is_radio_param_config_changed(&mgr_radio_data->oper, &radio_data->oper) == true)) {
        // radio data changed apply
        is_changed = 1;
#if defined(CONFIG_IEEE80211BE)
        /* Capture BE/enable transition before mgr cache is overwritten below. */
        if (is_radio_mlo_trigger_changed(&mgr_radio_data->oper, &radio_data->oper)) {
            mlo_changed_radio_bitmap |= (1u << mgr_radio_data->vaps.radio_index);
        }
#endif // CONFIG_IEEE80211BE
        if (IS_CHANGED(mgr_radio_data->oper.enable, radio_data->oper.enable) &&
            is_6g_supported_device(&mgr->hal_cap.wifi_prop)) {
            wifi_util_info_print(WIFI_MGR,
                "Radio enable field is modified from mgr_radio_data->oper->enable=%d and "
                "radio_data->oper->enable=%d\n",
                mgr_radio_data->oper.enable, radio_data->oper.enable);
            is_radio_6g_modified = true;
        }
        wifi_util_info_print(WIFI_MGR,
            "%s:%d: Change detected in received radio config, applying new configuration for "
            "radio: %s\n",
            __func__, __LINE__, radio_data->name);
        radio_param_config_changed_event_logging(&mgr_radio_data->oper, &radio_data->oper,
            radio_data->name);
        print_wifi_hal_radio_data(WIFI_WEBCONFIG, "old", radio_index, &mgr_radio_data->oper);
        print_wifi_hal_radio_data(WIFI_WEBCONFIG, "New", radio_index, &radio_data->oper);

        // Optimizer will try to change, channel on current STA along with parent change, So it
        // shouldn't skip for pods.
        if (ctrl->network_mode == rdk_dev_mode_type_ext) {
            vap_svc_t *ext_svc;
            ext_svc = get_svc_by_type(ctrl, vap_svc_type_mesh_ext);
            if (ext_svc != NULL) {
                vap_svc_ext_t *ext;
                ext = &ext_svc->u.ext;
                unsigned int connected_radio_index = 0;
                connected_radio_index = get_radio_index_for_vap_index(ext_svc->prop,
                    ext->connected_vap_index);
                if ((ext->conn_state == connection_state_connected) &&
                    (connected_radio_index == mgr_radio_data->vaps.radio_index) &&
                    (mgr_radio_data->oper.channel != radio_data->oper.channel)) {
                    start_wifi_sched_timer(mgr_radio_data->vaps.radio_index, ctrl, wifi_csa_sched);
                    ext_svc->event_fn(ext_svc, wifi_event_type_webconfig,
                        wifi_event_webconfig_set_data, vap_svc_event_none, &radio_data->oper);
                    // driver does not change channel in STA connected state therefore skip
                    // wifi_hal_setRadioOperatingParameters and update channel on disconnection/CSA
                    return RETURN_OK;
                }
            }
        }
#if defined(FEATURE_SUPPORT_ECOPOWERDOWN)
        // Save the ECO mode state before update to the DB
        old_ecomode = mgr_radio_data->oper.EcoPowerDown;
        new_ecomode = radio_data->oper.EcoPowerDown;
        if (old_ecomode != new_ecomode) {
            radio_data->oper.enable = ((new_ecomode) ? false : true);
            wifi_util_info_print(WIFI_MGR,
                "%s:%d:Changing radio enable status:radio_data->oper.enable= %d\n", __func__,
                __LINE__, radio_data->oper.enable);
        }
#endif // defined(FEATURE_SUPPORT_ECOPOWERDOWN)
        wifi_util_dbg_print(WIFI_WEBCONFIG, "[%s]:WIFI RFC OW CORE THREAD DISABLED \r\n",
            __FUNCTION__);

        if (wifi_radio_operationParam_validation(&mgr->hal_cap, &radio_data->oper) != RETURN_OK) {
            wifi_util_error_print(WIFI_MGR, "%s:%d: failed to validate %s parameters\n", __func__,
                __LINE__, radio_data->name);
            return RETURN_ERR;
        }

        ret = wifi_hal_setRadioOperatingParameters(mgr_radio_data->vaps.radio_index,
            &radio_data->oper);

        if (ret != RETURN_OK) {
            wifi_util_error_print(WIFI_MGR, "%s:%d: failed to apply\n", __func__, __LINE__);
            return RETURN_ERR;
        }
        wifi_util_dbg_print(WIFI_MGR, "%s:%d: config applied.\n", __func__, __LINE__);

        start_wifi_sched_timer(mgr_radio_data->vaps.radio_index, ctrl, wifi_radio_sched);

        if (is_csa_sched_timer_trigger(&mgr_radio_data->oper, &radio_data->oper) == true) {
            start_wifi_sched_timer(mgr_radio_data->vaps.radio_index, ctrl, wifi_csa_sched);
        }
    }

    if (is_changed) {
        // write the value to database
#ifndef LINUX_VM_PORT
        wifidb_update_wifi_radio_config(mgr_radio_data->vaps.radio_index, &radio_data->oper,
            &radio_data->feature);
#else
        // Update the cache in case of Linux targets
        memcpy(&mgr_radio_data->oper, &radio_data->oper, sizeof(wifi_radio_operationParam_t));
#endif

#if defined(FEATURE_SUPPORT_ECOPOWERDOWN)
        // Upload the telemetry marker and reboot the device
        // only if there is a change in the DM Device.WiFi.Radio.{i}.X_RDK_EcoPowerDown
        wifi_util_info_print(WIFI_MGR, "%s:%d: oldEco = %d  newEco = %d\n", __func__, __LINE__,
            old_ecomode, new_ecomode);
        if (old_ecomode != new_ecomode) {
            // write the value to database and reboot
            /* mgr cache is normally refreshed async by the OVSDB monitor callback;
             * update it now so the pre-reboot ack reflects the applied config */
            pthread_mutex_lock(&mgr->data_cache_lock);
            memcpy(&mgr_radio_data->oper, &radio_data->oper, sizeof(wifi_radio_operationParam_t));
            memcpy(&mgr_radio_data->feature, &radio_data->feature, sizeof(wifi_radio_feature_param_t));
            pthread_mutex_unlock(&mgr->data_cache_lock);
            webconfig_send_radio_subdoc_status(ctrl, doc_type);
            ecomode_telemetry_update_and_reboot(radio_index, new_ecomode);
        }
#endif // defined(FEATURE_SUPPORT_ECOPOWERDOWN)
        if (is_radio_6g_modified) {
            pub_svc = get_svc_by_type(ctrl, vap_svc_type_public);
            if (pub_svc->event_fn != NULL) {
                pub_svc->event_fn(pub_svc, wifi_event_type_command, wifi_event_type_xfinity_rrm,
                    vap_svc_event_none, NULL);
            }
        }
    } else {
        wifi_util_info_print(WIFI_MGR,
            "%s:%d: Received radio config for radio %u is same, not applying\n", __func__, __LINE__,
            mgr_radio_data->vaps.radio_index);
    }

#if defined(CONFIG_IEEE80211BE)
    /* A BE-variant or enable change alters MLO eligibility. Re-apply the
     * fronthaul VAP subdocs so update_mld_groups re-resolves groups against
     * the new radio state. */
    if (mlo_changed_radio_bitmap != 0) {
        trigger_mlo_vap_reconfiguration(ctrl, mlo_changed_radio_bitmap);
    }
#endif // CONFIG_IEEE80211BE
    return RETURN_OK;
}

int push_data_to_apply_pending_queue(webconfig_subdoc_data_t *data)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    webconfig_subdoc_data_t *temp_data;
    temp_data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (temp_data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Unable to allocate memory for subdoc_data type:%d\n", __func__, __LINE__, data->type);
        return RETURN_ERR;
    }
    memcpy(temp_data, data, sizeof(webconfig_subdoc_data_t));
    temp_data->u.encoded.raw = strdup(data->u.encoded.raw);
    queue_push(ctrl->vif_apply_pending_queue, temp_data);
    apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_webconfig, wifi_event_webconfig_data_to_apply_pending_queue, data);
    return RETURN_OK;
}

void webconfig_analytic_event_data_to_hal_apply(webconfig_subdoc_data_t *data)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    apps_mgr_analytics_event(&ctrl->apps_mgr, wifi_event_type_webconfig, wifi_event_webconfig_data_to_hal_apply, data);
    return;
}


void process_managed_wifi_enable()
{
   /* Use Hotspot Secure 5G VAP as the RADIUS source for all LnF bands.*/
    int r5g = 0;
    if (convert_freq_band_to_radio_index(WIFI_FREQUENCY_5_BAND, &r5g) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to get 5G radio index\n", __func__, __LINE__);
        return;
    }
    UINT hotspot5g_ap = getApFromRadioIndex(r5g, VAP_PREFIX_HOTSPOT_SECURE);
    wifi_vap_info_t *hotspot5g_vap_info = get_wifidb_vap_parameters(hotspot5g_ap);
    if (!hotspot5g_vap_info) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Hotspot 5G Secure VAP info not found\n", __func__, __LINE__);
        return;
    }

    for (UINT rIdx = 0; rIdx < getNumberRadios(); rIdx++) {
        UINT lnf_ap_index = getApFromRadioIndex(rIdx, VAP_PREFIX_LNF_PSK);
        wifi_vap_info_t *lnf_vap_info = get_wifidb_vap_parameters(lnf_ap_index);
        if (!lnf_vap_info) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to get LNF VAP info for radio %u\n", __func__, __LINE__, rIdx);
            continue;
        }
        if (should_process_hotspot_config_change(lnf_vap_info, hotspot5g_vap_info)) {
            update_vap_params_to_hal_and_db(lnf_vap_info, lnf_vap_info->u.bss_info.enabled);
            wifi_util_info_print(WIFI_CTRL,"%s:%d LnF VAP %s RADIUS config updated from Hotspot 5G\n",__func__,__LINE__,lnf_vap_info->vap_name);
        }
    }
}

webconfig_error_t webconfig_ctrl_apply(webconfig_subdoc_t *doc, webconfig_subdoc_data_t *data)
{
    int ret = RETURN_OK;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    vap_svc_t  *pub_svc = NULL;
    wifi_ctrl_webconfig_state_t conf_state_pending;
    wifi_ctrl_webconfig_state_t radio_state_pending;

    wifi_util_info_print(WIFI_WEBCONFIG, "%s:%d: webconfig_state:%02x doc_type:%d doc_name:%s\n", 
            __func__, __LINE__, ctrl->webconfig_state, doc->type, doc->name);

    switch (doc->type) {
        case webconfig_subdoc_type_unknown:
            wifi_util_error_print(WIFI_MGR, "%s:%d: Unknown webconfig subdoc\n", __func__, __LINE__);
        break;

        case webconfig_subdoc_type_radio:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_radio_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_radio_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_radio_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_radio_apply(ctrl, &data->u.decoded);

                }
            }
        break;

        case webconfig_subdoc_type_private:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_vap_private_cfg_rsp_pending) {
                    ctrl->webconfig_state  &= ~ctrl_webconfig_state_vap_private_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_private_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_private_vap_apply(ctrl, &data->u.decoded);
                    if (ret != RETURN_OK) {
                        static uint8_t max_re_apply_retry = 0;
                        if (max_re_apply_retry < MAX_VAP_RE_CFG_APPLY_RETRY) {
                            if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d vap subdoc pending queue"
                                    " is failed\n", __func__, __LINE__);
                                return webconfig_error_apply;
                            }
                            max_re_apply_retry++;
                        } else {
                            max_re_apply_retry = 0;
                        }
                        // we will improve this code later.
                        // Beause this is not sending proper error code.
                        ret = RETURN_OK;
                    }
                }
            }
            //This is for captive_portal_check for private SSID when defaults modified
            captive_portal_check();
            break;

        case webconfig_subdoc_type_home:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_vap_home_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_vap_home_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_home_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_home_vap_apply(ctrl, &data->u.decoded);
                }
            }
        break;

        case webconfig_subdoc_type_xfinity:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_vap_xfinity_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_vap_xfinity_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_xfinity_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    // Apply CAC before the HAL path copies decoded data into the manager map,
                    // otherwise the CAC comparison sees no diff and OVSDB is left stale.
                    int cac_ret = webconfig_cac_apply(ctrl, &data->u.decoded);
                    if (cac_ret != RETURN_OK) {
                        wifi_util_error_print(WIFI_CTRL,
                            "%s:%d: webconfig_cac_apply failed ret:%d\n", __func__, __LINE__,
                            cac_ret);
                    }
                    ret = webconfig_hal_xfinity_vap_apply(ctrl, &data->u.decoded);
                    if (cac_ret != RETURN_OK) {
                        ret = cac_ret;
                    }
                    bool status = ((ret == RETURN_OK) ? true : false);
                    hotspot_cfg_sem_signal(status);
                    wifi_util_info_print(WIFI_CTRL,":%s:%d xfinity blob cfg status:%d\n", __func__, __LINE__, ret);
                    process_managed_wifi_enable();
                    if (is_6g_supported_device((&(get_wifimgr_obj())->hal_cap.wifi_prop))) {
                        wifi_util_info_print(WIFI_CTRL,"6g supported device add rnr of 6g\n");
                        pub_svc = get_svc_by_type(ctrl, vap_svc_type_public);
                        if (pub_svc->event_fn != NULL) {
                             pub_svc->event_fn(pub_svc, wifi_event_type_command, wifi_event_type_xfinity_rrm,
                             vap_svc_event_none,NULL);
                        }
                    }
                }
            }
        break;

        case webconfig_subdoc_type_lnf:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_vap_lnf_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_vap_lnf_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_lnf_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_lnf_vap_apply(ctrl, &data->u.decoded);
                }
            }
        break;

        case webconfig_subdoc_type_mesh:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_vap_mesh_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_vap_mesh_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_mesh_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_mesh_vap_apply(ctrl, &data->u.decoded);
                    if (ret != RETURN_OK) {
                        wifi_util_error_print(WIFI_MGR, "%s:%d: mesh webconfig subdoc failed\n", __func__, __LINE__);
                        return webconfig_error_apply;
                    }
                    ret = webconfig_hal_mac_filter_apply(ctrl, &data->u.decoded, doc->type);
                    if (ret != RETURN_OK) {
                        wifi_util_error_print(WIFI_MGR, "%s:%d: macfilter for mesh webconfig subdoc failed\n", __func__, __LINE__);
                        return webconfig_error_apply;
                    }
                }
            }
        break;

        case webconfig_subdoc_type_mesh_sta:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & (ctrl_webconfig_state_factoryreset_cfg_rsp_pending |
                                                ctrl_webconfig_state_sta_conn_status_rsp_pending |
                                                ctrl_webconfig_state_vap_mesh_sta_cfg_rsp_pending)) {
                    ctrl->webconfig_state &= ~(ctrl_webconfig_state_factoryreset_cfg_rsp_pending |
                                                ctrl_webconfig_state_sta_conn_status_rsp_pending |
                                                ctrl_webconfig_state_vap_mesh_sta_cfg_rsp_pending);
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_mesh_sta_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_mesh_sta_vap_apply(ctrl, &data->u.decoded);
                    is_sta_set = true;
                }
            }
            break;


        case webconfig_subdoc_type_mesh_backhaul:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_vap_mesh_backhaul_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_vap_mesh_backhaul_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_mesh_backhaul_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_mesh_backhaul_vap_apply(ctrl, &data->u.decoded);
                    if (ret != RETURN_OK) {
                        wifi_util_error_print(WIFI_MGR, "%s:%d: mesh webconfig subdoc failed\n", __func__, __LINE__);
                        return webconfig_error_apply;
                    }
                    ret = webconfig_hal_mac_filter_apply(ctrl, &data->u.decoded, doc->type);
                    if (ret != RETURN_OK) {
                        wifi_util_error_print(WIFI_MGR, "%s:%d: macfilter for mesh webconfig subdoc failed\n", __func__, __LINE__);
                        return webconfig_error_apply;
                    }
                }
            }
            break;

        case webconfig_subdoc_type_mesh_backhaul_sta:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_vap_mesh_backhaul_sta_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_vap_mesh_backhaul_sta_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= ctrl_webconfig_state_vap_mesh_backhaul_sta_cfg_rsp_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_mesh_sta_vap_apply(ctrl, &data->u.decoded);
                    if (ret != RETURN_OK) {
                        wifi_util_error_print(WIFI_MGR, "%s:%d: mesh webconfig subdoc failed\n", __func__, __LINE__);
                        return webconfig_error_apply;
                    }
                    is_sta_set = true;
                }
            }
            break;

        case webconfig_subdoc_type_mac_filter:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_macfilter_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_macfilter_cfg_rsp_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                ctrl->webconfig_state |= ctrl_webconfig_state_macfilter_cfg_rsp_pending;
                ret = webconfig_hal_mac_filter_apply(ctrl, &data->u.decoded, doc->type);
                if (ret != RETURN_OK) {
                    wifi_util_error_print(WIFI_MGR, "%s:%d: macfilter subdoc failed\n", __func__, __LINE__);
                    return webconfig_error_apply;
                }
            }
            break;
        case webconfig_subdoc_type_blaster:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                /* If Device is operating in POD Mode, send the status to cloud */
                if (ctrl->network_mode == rdk_dev_mode_type_ext ||
                    ctrl->network_mode == rdk_dev_mode_type_em_node) {
                    if (ctrl->webconfig_state & ctrl_webconfig_state_blaster_cfg_init_rsp_pending) {
                        wifi_util_info_print(WIFI_CTRL, "%s:%d: Blaster Status updated as new\n", __func__, __LINE__);
                        ctrl->webconfig_state &= ~ctrl_webconfig_state_blaster_cfg_init_rsp_pending;
                        ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                    } else if (ctrl->webconfig_state & ctrl_webconfig_state_blaster_cfg_complete_rsp_pending) {
                        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Blaster Status updated as complete\n", __func__, __LINE__);
                        ctrl->webconfig_state &= ~ctrl_webconfig_state_blaster_cfg_complete_rsp_pending;
                        ret = webconfig_bus_apply(ctrl, &data->u.encoded);

                    }
                } else if (ctrl->network_mode == rdk_dev_mode_type_gw ||
                    ctrl->network_mode == rdk_dev_mode_type_em_colocated_node) {
                    ctrl->webconfig_state &= ~(ctrl_webconfig_state_blaster_cfg_init_rsp_pending | ctrl_webconfig_state_blaster_cfg_complete_rsp_pending);
                    wifi_util_error_print(WIFI_CTRL, "%s:%d: Device is in GW Mode. No need to send blaster status\n", __func__, __LINE__);
                }
            } else {
                ret = webconfig_blaster_apply(ctrl, &data->u.decoded);
            }
            break;

        case webconfig_subdoc_type_harvester:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: havester webconfig subdoc\n", __func__, __LINE__);
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                wifi_util_error_print(WIFI_MGR, "%s:%d: Not expected publish of havester webconfig subdoc\n", __func__, __LINE__);
            }
            break;

        case webconfig_subdoc_type_cac:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: cac webconfig subdoc\n", __func__, __LINE__);
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_cac_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_cac_cfg_rsp_pending;
                    wifi_util_info_print(WIFI_MGR, "%s:%d: Bus Publish of cac webconfig subdoc\n",
                        __func__, __LINE__);
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                ctrl->webconfig_state |= ctrl_webconfig_state_cac_cfg_rsp_pending;
                wifi_util_dbg_print(WIFI_MGR, "%s:%d: webconfig cac apply \n", __func__, __LINE__);
                ret = webconfig_cac_apply(ctrl, &data->u.decoded);
            }
            break;

        case webconfig_subdoc_type_memwraptool:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: memwraptool webconfig subdoc\n", __func__,
                __LINE__);
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                wifi_util_error_print(WIFI_MGR,
                    "%s:%d: Not expected publish of memwraptool webconfig subdoc\n", __func__,
                    __LINE__);
            } else {
                ret = webconfig_memwraptool_apply(ctrl, &data->u.decoded);
            }
            break;

    case webconfig_subdoc_type_ignite:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: Ignite webconfig subdoc\n", __func__,
                __LINE__);
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                wifi_util_error_print(WIFI_MGR,
                    "%s:%d: Not expected publish of ignite webconfig subdoc\n", __func__,
                    __LINE__);
            } else {
                ret = webconfig_ignite_apply(ctrl, &data->u.decoded);
            }
            break;

        case webconfig_subdoc_type_wifi_config:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: global webconfig subdoc\n", __func__, __LINE__);
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_wifi_config_cfg_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_wifi_config_cfg_rsp_pending;
                    wifi_util_info_print(WIFI_MGR, "%s:%d: Publish of global wifi webconfig subdoc\n", __func__, __LINE__);
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                ctrl->webconfig_state |= ctrl_webconfig_state_wifi_config_cfg_rsp_pending;
                ret = webconfig_global_config_apply(ctrl, &data->u.decoded);
            }
            break;

        case webconfig_subdoc_type_associated_clients:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: associated clients webconfig subdoc\n", __func__,
                __LINE__);
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state &
                    ctrl_webconfig_state_associated_clients_cfg_rsp_pending) {
                    ctrl->webconfig_state &=
                        ~ctrl_webconfig_state_associated_clients_cfg_rsp_pending;
                    ret = webconfig_client_notify_apply(ctrl, &data->u.encoded);
                } else if (ctrl->webconfig_state &
                    ctrl_webconfig_state_associated_clients_full_cfg_rsp_pending) {
                    ctrl->webconfig_state &=
                        ~ctrl_webconfig_state_associated_clients_full_cfg_rsp_pending;
                    ret = webconfig_client_notify_apply(ctrl, &data->u.encoded);
                }
            } else {
                wifi_util_error_print(WIFI_MGR,
                    "%s:%d: Not expected apply to associated clients webconfig subdoc\n", __func__,
                    __LINE__);
            }
            break;

        case webconfig_subdoc_type_null:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: null webconfig subdoc\n", __func__, __LINE__);
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                ret = webconfig_null_subdoc_notify_apply(ctrl, &data->u.encoded);
            } else {
                wifi_util_error_print(WIFI_MGR, "%s:%d: Not expected apply to null webconfig subdoc\n", __func__, __LINE__);
            }
            break;

        case webconfig_subdoc_type_steering_config:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                //Not Applicable
            } else {
                wifi_util_dbg_print(WIFI_MGR, "%s:%d: steering config subdoc\n", __func__, __LINE__);
                ret = webconfig_steering_config_apply(ctrl, &data->u.decoded);
                if (ret != RETURN_OK) {
                    wifi_util_dbg_print(WIFI_MGR, "%s:%d: steering_config failed\n", __func__, __LINE__);
                    return webconfig_error_apply;
                }
            }
            break;

        case webconfig_subdoc_type_stats_config:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                //Not Applicable
            } else {
                wifi_util_dbg_print(WIFI_MGR, "%s:%d: stats config subdoc\n", __func__, __LINE__);
#if SM_APP
                wifi_util_dbg_print(WIFI_MGR, "%s:%d: sending config for handling by sm app\n", __func__, __LINE__);
                ret = apps_mgr_sm_event(&ctrl->apps_mgr, wifi_event_type_webconfig, wifi_event_webconfig_set_data_ovsm, (void *)data);
#else
                ret = webconfig_stats_config_apply(ctrl, &data->u.decoded);
#endif
                if (ret != RETURN_OK) {
                    wifi_util_dbg_print(WIFI_MGR, "%s:%d: stats config failed\n", __func__, __LINE__);
                    return webconfig_error_apply;
                }
            }
            break;

        case webconfig_subdoc_type_steering_clients:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & ctrl_webconfig_state_steering_clients_rsp_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_steering_clients_rsp_pending;
                    //TBD : to uncomment as part of integration of steering clients hal wrapper
                    //ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                ctrl->webconfig_state |= ctrl_webconfig_state_steering_clients_rsp_pending;
                wifi_util_dbg_print(WIFI_MGR, "%s:%d: steering clients subdoc\n", __func__, __LINE__);
                ret = webconfig_steering_clients_apply(ctrl, &data->u.decoded);
                if (ret != RETURN_OK) {
                    wifi_util_dbg_print(WIFI_MGR, "%s:%d: steering clients subdoc failed\n", __func__, __LINE__);
                    return webconfig_error_apply;
                }
            }
            break;

        case webconfig_subdoc_type_vif_neighbors:
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                //Not Applicable
            } else {
                wifi_util_dbg_print(WIFI_MGR, "%s:%d: vif neighbors subdoc\n", __func__, __LINE__);
                ret = webconfig_vif_neighbors_apply(ctrl, &data->u.decoded);
                if (ret != RETURN_OK) {
                    wifi_util_dbg_print(WIFI_MGR, "%s:%d: vif neighbors failed\n", __func__, __LINE__);
                    return webconfig_error_apply;
                }
            }
            break;

        case webconfig_subdoc_type_dml:
            wifi_util_dbg_print(WIFI_MGR, "%s:%d: sending subdoc:%s\n", __func__, __LINE__, doc->name);
#ifdef WEBCONFIG_TESTS_OVER_QUEUE
            push_data_to_consumer_queue((unsigned char *)data->u.encoded.raw, strlen(data->u.encoded.raw), consumer_event_type_webconfig, consumer_event_webconfig_set_data);
#else
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & WEBCONFIG_DML_SUBDOC_STATES) {
                    ctrl->webconfig_state &= ~WEBCONFIG_DML_SUBDOC_STATES;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                } else if (ctrl->webconfig_state & ctrl_webconfig_state_trigger_dml_thread_data_update_pending) {
                    ctrl->webconfig_state &= ~ctrl_webconfig_state_trigger_dml_thread_data_update_pending;
                    ret = webconfig_bus_apply_for_dml_thread_update(ctrl, &data->u.encoded);
                }

            } else {
                wifi_util_error_print(WIFI_MGR, "%s:%d: Not expected apply to dml webconfig subdoc\n", __func__, __LINE__);
            }
#endif
            break;

        case webconfig_subdoc_type_vap_24G:
        case webconfig_subdoc_type_vap_5G:
        case webconfig_subdoc_type_vap_6G:
            if (doc->type == webconfig_subdoc_type_vap_24G) {
                conf_state_pending = ctrl_webconfig_state_vap_24G_cfg_rsp_pending;
            } else if (doc->type == webconfig_subdoc_type_vap_5G) {
                conf_state_pending = ctrl_webconfig_state_vap_5G_cfg_rsp_pending;
            } else {
                conf_state_pending = ctrl_webconfig_state_vap_6G_cfg_rsp_pending;
            }
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & conf_state_pending) {
                    ctrl->webconfig_state &= ~conf_state_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= conf_state_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_multivap_apply(ctrl, &data->u.decoded, doc->type);
                }
            }
            // This is for captive_portal_check for private SSID when defaults modified
            captive_portal_check();
            break;

        case webconfig_subdoc_type_radio_24G:
        case webconfig_subdoc_type_radio_5G:
        case webconfig_subdoc_type_radio_6G:
            if (doc->type == webconfig_subdoc_type_radio_24G) {
                radio_state_pending = ctrl_webconfig_state_radio_24G_rsp_pending;
            } else if (doc->type == webconfig_subdoc_type_radio_5G) {
                radio_state_pending = ctrl_webconfig_state_radio_5G_rsp_pending;
            } else {
                radio_state_pending = ctrl_webconfig_state_radio_6G_rsp_pending;
            }
            if (data->descriptor & webconfig_data_descriptor_encoded) {
                if (ctrl->webconfig_state & radio_state_pending) {
                    ctrl->webconfig_state &= ~radio_state_pending;
                    ret = webconfig_bus_apply(ctrl, &data->u.encoded);
                }
            } else {
                if (check_wifi_csa_sched_timeout_active_status(ctrl) == true) {
                    if (push_data_to_apply_pending_queue(data) != RETURN_OK) {
                        return webconfig_error_apply;
                    }
                } else {
                    ctrl->webconfig_state |= radio_state_pending;
                    webconfig_analytic_event_data_to_hal_apply(data);
                    ret = webconfig_hal_single_radio_apply(ctrl, &data->u.decoded, doc->type);

                }
            }
        break;

        case webconfig_subdoc_type_nasta_query:
            if (!(data->descriptor & webconfig_data_descriptor_encoded)) {
                ret = webconfig_nasta_apply(ctrl, &data->u.decoded);
            }
        break;

        default:
            break;
    }

    wifi_util_info_print(WIFI_WEBCONFIG, "%s:%d: new webconfig_state:%02x\n",
                                        __func__, __LINE__, ctrl->webconfig_state);

    return ((ret == RETURN_OK) ? webconfig_error_none:webconfig_error_apply);
}

void create_station_with_xfinity_credentials(webconfig_subdoc_data_t *data, int num_vaps, wifi_vap_name_t *vap_names)
{
    int vap_index, radio_index = 0, vap_array_index = 0;
    int status = RETURN_OK;

    for (int i = 0; i < num_vaps; i++) {
        vap_index = convert_vap_name_to_index(&data->u.decoded.hal_cap.wifi_prop, vap_names[i]);
        if (vap_index == RETURN_ERR) {
            continue;
        }
        status = get_vap_and_radio_index_from_vap_instance(&data->u.decoded.hal_cap.wifi_prop,
                vap_index, (uint8_t *)&radio_index, (uint8_t *)&vap_array_index);
        if (status == RETURN_ERR) {
            break;
        }
        wifi_util_info_print(WIFI_CTRL, "%s:%d vap-idx : %d radio-idx : %d vap-array-idx : %d\n", __func__, __LINE__,
                vap_index, radio_index, vap_array_index);

        data->u.decoded.radios[radio_index]
            .vaps.vap_map.vap_array[vap_array_index]
            .u.sta_info.ignite_enabled = true;

        wifi_util_info_print(WIFI_CTRL, "%s:%d SSID: %s vap-enable: %d ignite-enable: %d eap-type: %d phase: %d bridge: %s\n",
            __func__, __LINE__, data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.repurposed_ssid,
            data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.enabled,
            data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.ignite_enabled,
            data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.repurposed_radius.eap_type,
            data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.repurposed_radius.phase2,
            data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].repurposed_bridge_name);
    }
}

static void create_station_with_private_credentials(webconfig_subdoc_data_t *data, int num_vaps, int private_num_vaps, wifi_vap_name_t *private_vap_names, wifi_vap_name_t *vap_names)
{
    int private_vap_index = 0, radio_index = 0, vap_index = 0, band = 0;
    int status = RETURN_OK;
    int vap_array_index = 0, private_vap_array_index = 0;
    char tmp_ssid[SSID_MAX_LEN + 1] = {0};
    char tmp_key[KEY_MAX_LEN + 1] = {0};

    for (int i = 0; i < num_vaps || i < private_num_vaps; i++) {
        vap_index = convert_vap_name_to_index(&data->u.decoded.hal_cap.wifi_prop, vap_names[i]);
        if (vap_index == RETURN_ERR) {
            continue;
        }
        private_vap_index = convert_vap_name_to_index(&data->u.decoded.hal_cap.wifi_prop, private_vap_names[i]);
        if (private_vap_index == RETURN_ERR) {
            continue;
        }
        status = get_vap_and_radio_index_from_vap_instance(&data->u.decoded.hal_cap.wifi_prop, vap_index,
                (uint8_t *)&radio_index, (uint8_t *)&vap_array_index);
        if (status == RETURN_ERR) {
            break;
        }
        status = get_vap_and_radio_index_from_vap_instance(&data->u.decoded.hal_cap.wifi_prop, private_vap_index,
                (uint8_t *)&radio_index, (uint8_t *)&private_vap_array_index);
        if (status == RETURN_ERR) {
            break;
        }
        else {
            wifi_util_info_print(WIFI_CTRL, "%s:%d pvt_ssid= %s\n", __func__, __LINE__,
                 data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[private_vap_array_index].u.bss_info.ssid);
            snprintf(tmp_ssid, sizeof(tmp_ssid), "%s",
                 data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[private_vap_array_index].u.bss_info.ssid);
            snprintf(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.ssid,
                 sizeof(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.ssid),
                 "%s", tmp_ssid);
            snprintf(tmp_key, sizeof(tmp_key), "%s",
                 data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[private_vap_array_index].u.bss_info.security.u.key.key);
            snprintf(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.u.key.key,
                 sizeof(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.u.key.key),
                 "%s", tmp_key);
            convert_radio_index_to_freq_band(&data->u.decoded.hal_cap.wifi_prop, radio_index,&band);
            if (band == WIFI_FREQUENCY_6_BAND) {
                data->u.decoded.radios[radio_index]
                    .vaps.vap_map.vap_array[vap_array_index]
                    .u.sta_info.security.mode = wifi_security_mode_wpa3_personal;
            } else {
                data->u.decoded.radios[radio_index]
                    .vaps.vap_map.vap_array[vap_array_index]
                    .u.sta_info.security.mode = wifi_security_mode_wpa2_personal;
            }
            data->u.decoded.radios[radio_index]
                .vaps.vap_map.vap_array[vap_array_index]
                .u.sta_info.ignite_enabled = false;

            data->u.decoded.radios[radio_index]
                .vaps.vap_map.vap_array[vap_array_index]
                .u.sta_info.security.u.radius.eap_type = WIFI_EAP_TYPE_NONE;

            data->u.decoded.radios[radio_index]
                .vaps.vap_map.vap_array[vap_array_index]
                .u.sta_info.enabled = true;
        }

    }
}

int create_station_with_default_credentials(webconfig_subdoc_data_t *data, int num_vaps, wifi_vap_name_t *vap_names)
{
    int vap_index, radio_index = 0, vap_array_index = 0, band = 0;
    int status = RETURN_OK;
    char password[128] = { 0 };

    for (int i = 0; i < num_vaps; i++) {
        vap_index = convert_vap_name_to_index(&data->u.decoded.hal_cap.wifi_prop, vap_names[i]);
        if (vap_index == RETURN_ERR) {
            continue;
        }
        status = get_vap_and_radio_index_from_vap_instance(&data->u.decoded.hal_cap.wifi_prop,
                vap_index, (uint8_t *)&radio_index, (uint8_t *)&vap_array_index);
        if (status == RETURN_ERR) {
            return status;
        } else {
            convert_radio_index_to_freq_band(&data->u.decoded.hal_cap.wifi_prop, radio_index, &band);
            snprintf(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.ssid,
                     sizeof(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.ssid),
                     "we.connect.yellowstone");
            wifi_util_info_print(WIFI_CTRL, "%s:%d Default SSID: %s\n", __func__, __LINE__,
                data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.ssid);
            if (band == WIFI_FREQUENCY_6_BAND) {
                data->u.decoded.radios[radio_index]
                    .vaps.vap_map.vap_array[vap_array_index]
                    .u.sta_info.security.mode = wifi_security_mode_wpa3_personal;
            } else {
                data->u.decoded.radios[radio_index]
                    .vaps.vap_map.vap_array[vap_array_index]
                    .u.sta_info.security.mode = wifi_security_mode_wpa2_personal;
            }
            memset(password, 0, sizeof(password));
            if (wifi_hal_get_default_keypassphrase(password, vap_index) == 0) {
                snprintf(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.u.key.key,
                          sizeof(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.u.key.key),
                          "%s", password);
            } else {
                snprintf(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.u.key.key,
                          sizeof(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].u.sta_info.security.u.key.key),
                          "%s", "12345678");
            }
            memset(&data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].bridge_name, '\0',
                    sizeof(data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index].bridge_name));
            data->u.decoded.radios[radio_index]
                .vaps.vap_map.vap_array[vap_array_index]
                .u.sta_info.ignite_enabled = false;
            data->u.decoded.radios[radio_index]
                .vaps.vap_map.vap_array[vap_array_index]
                .u.sta_info.enabled = false;
            data->u.decoded.radios[radio_index]
                .vaps.vap_map.vap_array[vap_array_index]
                .u.sta_info.security.u.radius.eap_type = WIFI_EAP_TYPE_NONE;
        }
    }

    return status;
}

void start_station_vaps(bool is_private, bool rf_status)
{
    webconfig_subdoc_data_t *data = NULL;
    char *str;
    unsigned int private_num_vaps = 0;
    wifi_vap_name_t vap_names[MAX_NUM_RADIOS] = { 0 }, private_vap_names[MAX_NUM_RADIOS] = {0};
    wifi_ctrl_t *ctrl;
    ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));

    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d malloc failed to allocate webconfig_subdoc_data_t, size %d\n",
            __func__, __LINE__, sizeof(webconfig_subdoc_data_t));
        return;
    }

    webconfig_init_subdoc_data(data);
    unsigned int num_vaps = get_list_of_mesh_sta(&data->u.decoded.hal_cap.wifi_prop, MAX_NUM_RADIOS,
        &vap_names[0]);
    if (rf_status && !is_private) {
        wifi_util_info_print(WIFI_CTRL,
            "%s:%d RF is down creating station with Hotspot credentials\n", __func__, __LINE__);
        hotspot_timing_start();
        create_station_with_xfinity_credentials(data, num_vaps, vap_names);
    } else if (rf_status) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d Creating station with Private credentials\n", __func__, __LINE__);
        private_num_vaps = get_list_of_private_ssid(&data->u.decoded.hal_cap.wifi_prop, MAX_NUM_RADIOS, &private_vap_names[0]);
        create_station_with_private_credentials(data, num_vaps, private_num_vaps, private_vap_names, vap_names);
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s:%d Station vaps going back to Default case\n", __func__,
            __LINE__);
        (void)create_station_with_default_credentials(data, num_vaps, vap_names);
        if ((rf_status == 0) && (!is_private)) {
            wifi_util_info_print(WIFI_CTRL,
                "%s:%d Docsis enabled and no private vap config detected\n", __func__, __LINE__);
            hotspot_timing_stop();
        }
    }
    if (webconfig_encode(&ctrl->webconfig, data, webconfig_subdoc_type_mesh_sta) == webconfig_error_none) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d webconfig_encode success\n", __func__, __LINE__);
        str = data->u.encoded.raw;
        push_event_to_ctrl_queue(str, strlen(str), wifi_event_type_webconfig,
            wifi_event_webconfig_set_data_dml, NULL);
    } else {
        webconfig_data_free(data);
    }
    free(data);
}

// register subdocs with webconfig_framework
int register_with_webconfig_framework()
{
    if(webconfig_single_doc_init() != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to register single subdocs with framework\n", __func__);
        return RETURN_ERR;
    }

    if(webconfig_multi_doc_init() != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to register multicomp subdocs with framework\n", __func__);
        return RETURN_ERR;
    }

    wifi_util_info_print(WIFI_CTRL, "%s: Done Registering\n", __func__);
    return RETURN_OK;
}
