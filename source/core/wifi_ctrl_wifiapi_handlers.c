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
#include <sys/stat.h>
#include <unistd.h>
#include "wifi_hal.h"
#include "wifi_ctrl.h"
#include "wifi_mgr.h"
#include "wifi_util.h"

char help[] = "Usage: wifi_api2 <WiFi API name> <args>";

/* 802.11V support */
#ifndef BTM_REQMODE_PREF_LIST_INCL
/* BSS Mgmt Transition Request Mode Field - 802.11v */
#define BTM_REQMODE_PREF_LIST_INCL 0x01
#define BTM_REQMODE_ABRIDGED 0x02
#define BTM_REQMODE_DISASSOC_IMMINENT 0x04
#define BTM_REQMODE_BSS_TERM_INCL 0x08
#define BTM_REQMODE_ESS_DISASSOC_IMNT 0x10
#endif

struct hal_api_info {
    char* name;
    unsigned int num_args;
    char* help;
} wifi_api_list[] =
{
    {"wifi_setRadioOperatingParameters",    2, "<radio index> <json file path>"},
    {"wifi_getRadioOperatingParameters",    1, "<radio index>"},
    {"wifi_createVAP",                      2, "<radio index> <json file path>"},
    {"wifi_getRadioVapInfoMap",             1, "<radio index>"},
    {"wifi_connect",                        1, "<ap index> [bssid] [ssid] [frequency]"},
    {"wifi_disconnect",                     1, "<ap index>"},
    {"wifi_getStationCapability",           1, "<ap index>"},
    {"wifi_getScanResults",                 1, "<ap index> [channel]"},
    {"wifi_getStationStats",                1, "<ap index>"},
    {"wifi_startScan",                      1, "<radio index>"},
    {"wifi_startNeighborScan",              3, "<vap index> <scan mode> <dwell time> [channels]"},
    {"wifi_getNeighboringWiFiStatus",       1, "<radio index>"},
    {"wifi_setBTMRequest",                  3, "<vap index> <client mac> <candidate mac> [disassoc imminent (0/1)] [disassoc timer (0-65535; used only if imminent=1)]"},
    {"wifi_setRMBeaconRequest",             3, "<vap index> <peer mac> <bssid>"},
    {"wifi_setNeighborReports",             2, "<vap index> <bssid>" },
    {"wifi_configNeighborReports",          3, "<vap index> <neighbor report enable> <neighbor report auto reply>" },
    {"wifi_hal_getRadioTemperature",        1, "<radio index>" },
    {"wifi_getRadioChannelStats",           1, "<radio index>"},
    {"wifi_getApAssociatedDeviceDiagnosticResult3",   1, "<vap index>"},
};



void wifiapi_printradioconfig(char *buff, unsigned int buff_size, wifi_radio_operationParam_t *radio_config)
{
    unsigned int i, idx = 0;
    idx += snprintf(&buff[idx], buff_size-idx, "radio Enable: %d\n", radio_config->enable);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "FreqBand:");
    if (idx >= buff_size) return;
    if (radio_config->band == WIFI_FREQUENCY_2_4_BAND) {
        idx += snprintf(&buff[idx], buff_size-idx, " 2.4 GHz\n");
    } else if (radio_config->band == WIFI_FREQUENCY_5_BAND) {
        idx += snprintf(&buff[idx], buff_size-idx, " 5 GHz\n");
    } else if (radio_config->band == WIFI_FREQUENCY_5H_BAND) {
        idx += snprintf(&buff[idx], buff_size-idx, " 5 GHz High\n");
    } else if (radio_config->band == WIFI_FREQUENCY_5L_BAND) {
        idx += snprintf(&buff[idx], buff_size-idx, " 5 GHz Low\n");
    } else if (radio_config->band == WIFI_FREQUENCY_6_BAND) {
        idx += snprintf(&buff[idx], buff_size-idx, " 6 GHz\n");
    } else {
        idx += snprintf(&buff[idx], buff_size-idx, "\n");
    }
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "autoChannelEnabled: %d\n", radio_config->autoChannelEnabled);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "channel: %d\n", radio_config->channel);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "numSecondaryChannels: %d\n", radio_config->numSecondaryChannels);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "channelSecondary: ");
    if (idx >= buff_size) return;
    for (i = 0; i < radio_config->numSecondaryChannels; i++) {
        idx += snprintf(&buff[idx], buff_size-idx, "%d ", radio_config->channelSecondary[i]);
    }
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "\nChannelWidth: ");
    if (idx >= buff_size) return;
    if (radio_config->channelWidth == WIFI_CHANNELBANDWIDTH_20MHZ) {
        idx += snprintf(&buff[idx], buff_size-idx, " 20 MHz");
    } else if (radio_config->channelWidth == WIFI_CHANNELBANDWIDTH_40MHZ) {
        idx += snprintf(&buff[idx], buff_size-idx, " 40 MHz");
    } else if (radio_config->channelWidth == WIFI_CHANNELBANDWIDTH_80MHZ) {
        idx += snprintf(&buff[idx], buff_size-idx, " 80 MHz");
    } else if (radio_config->channelWidth == WIFI_CHANNELBANDWIDTH_160MHZ) {
        idx += snprintf(&buff[idx], buff_size-idx, " 160 MHz");
    } else if (radio_config->channelWidth == WIFI_CHANNELBANDWIDTH_80_80MHZ) {
        idx += snprintf(&buff[idx], buff_size-idx, " 80+80 MHz");
    }
#ifdef CONFIG_IEEE80211BE
    else if (radio_config->channelWidth == WIFI_CHANNELBANDWIDTH_320MHZ) {
        idx += snprintf(&buff[idx], buff_size-idx, " 320 MHz");
    }
#endif /* CONFIG_IEEE80211BE */

    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "\nvariant:");
    if (idx >= buff_size) return;
    if (radio_config->variant & WIFI_80211_VARIANT_A) {
        idx += snprintf(&buff[idx], buff_size-idx, " a");
    } else if (radio_config->variant & WIFI_80211_VARIANT_B) {
        idx += snprintf(&buff[idx], buff_size-idx, " b");
    } else if (radio_config->variant & WIFI_80211_VARIANT_G) {
        idx += snprintf(&buff[idx], buff_size-idx, " g");
    } else if (radio_config->variant & WIFI_80211_VARIANT_N) {
        idx += snprintf(&buff[idx], buff_size-idx, " n");
    } else if (radio_config->variant & WIFI_80211_VARIANT_H) {
        idx += snprintf(&buff[idx], buff_size-idx, " h");
    } else if (radio_config->variant & WIFI_80211_VARIANT_AC) {
        idx += snprintf(&buff[idx], buff_size-idx, " ac");
    } else if (radio_config->variant & WIFI_80211_VARIANT_AD) {
        idx += snprintf(&buff[idx], buff_size-idx, " ad");
    } else if (radio_config->variant & WIFI_80211_VARIANT_AX) {
        idx += snprintf(&buff[idx], buff_size-idx, " ax");
    }
#ifdef CONFIG_IEEE80211BE
    else if (radio_config->variant & WIFI_80211_VARIANT_BE) {
        idx += snprintf(&buff[idx], buff_size-idx, " be");
    }
#endif /* CONFIG_IEEE80211BE */
#ifdef CONFIG_IEEE80211BN
    else if (radio_config->variant & WIFI_80211_VARIANT_BN) {
        idx += snprintf(&buff[idx], buff_size - idx, " bn");
    }
#endif /* CONFIG_IEEE80211BN */

    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "\ncsa_beacon_count: %d\n", radio_config->csa_beacon_count);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "countryCode: %d\n", radio_config->countryCode);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "DCSEnabled: %d\n", radio_config->DCSEnabled);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "dtimPeriod: %d\n", radio_config->dtimPeriod);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "beaconInterval: %d\n", radio_config->beaconInterval);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "operatingClass: %d\n", radio_config->operatingClass);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "basicDataTransmitRates: 0x%x\n", radio_config->basicDataTransmitRates);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "operationalDataTransmitRates: 0x%x\n", radio_config->operationalDataTransmitRates);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "fragmentationThreshold: %d\n", radio_config->fragmentationThreshold);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "guardInterval: 0x%x\n", radio_config->guardInterval);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "transmitPower: %d\n", radio_config->transmitPower);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "rtsThreshold: %d\n", radio_config->rtsThreshold);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "factoryResetSsid: %d\n", radio_config->factoryResetSsid);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "radioStatsMeasuringRate: %d\n", radio_config->radioStatsMeasuringRate);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "radioStatsMeasuringInterval: %d\n", radio_config->radioStatsMeasuringInterval);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "ctsProtection: %d\n", radio_config->ctsProtection);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "obssCoex: %d\n", radio_config->obssCoex);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "stbcEnable: %d\n", radio_config->stbcEnable);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "greenFieldEnable: %d\n", radio_config->greenFieldEnable);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "userControl: %d\n", radio_config->userControl);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "adminControl: %d\n", radio_config->adminControl);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "chanUtilThreshold: %d\n", radio_config->chanUtilThreshold);
    if (idx >= buff_size) return;
    idx += snprintf(&buff[idx], buff_size-idx, "chanUtilSelfHealEnable: %d\n", radio_config->chanUtilSelfHealEnable);

}

void wifiapi_printvapconfig(char *buff, unsigned int buff_size, wifi_vap_info_map_t *map)
{
    unsigned int i, idx = 0;
    wifi_back_haul_sta_t *sta;
    wifi_front_haul_bss_t *bss;
    wifi_vap_security_t *security;
    //wifi_interworking_t interworking;
    wifi_wps_t *wps;

    idx += snprintf(&buff[idx], buff_size-idx, "num_vaps: %d\n", map->num_vaps);
    if (idx >= buff_size) return;
    for (i = 0; i < map->num_vaps; i++) {
        security = &(map->vap_array[i].u.bss_info.security);
        //interworking = &(map->vap_array[i].u.bss_info.interworking);

        idx += snprintf(&buff[idx], buff_size-idx, "\n\nvap_index: %d\nvap_name: %s\nradio_index: %d\nbridge_name: %s\nvap_mode: %d\n",
                            map->vap_array[i].vap_index, map->vap_array[i].vap_name, map->vap_array[i].radio_index,
                            map->vap_array[i].bridge_name, map->vap_array[i].vap_mode);
        if (idx >= buff_size) return;

        if (map->vap_array[i].vap_mode == wifi_vap_mode_sta) {
            sta = &(map->vap_array[i].u.sta_info);
            idx += snprintf(&buff[idx], buff_size-idx, "ssid: %s\nbssid: %02X:%02X:%02X:%02X:%02X:%02X\nenabled: %d\n", sta->ssid, sta->bssid[0],
                                            sta->bssid[1], sta->bssid[2], sta->bssid[3],
                                            sta->bssid[4], sta->bssid[5], sta->enabled);
            if (idx >= buff_size) return;
            if (sta->conn_status == wifi_connection_status_disabled) {
                idx += snprintf(&buff[idx], buff_size-idx, "conn_status: disabled\n");
            } else if (sta->conn_status == wifi_connection_status_disconnected) {
                idx += snprintf(&buff[idx], buff_size-idx, "conn_status: disconnected\n");
            } else if (sta->conn_status == wifi_connection_status_connected) {
                idx += snprintf(&buff[idx], buff_size-idx, "conn_status: connected\n");
            } else {
                idx += snprintf(&buff[idx], buff_size-idx, "conn_status: invalid unkown value %d\n", sta->conn_status);
            }
            if (idx >= buff_size) return;
            idx += snprintf(&buff[idx], buff_size-idx, "scan period: %d\nscan channel: %d\nscan channel freq band: %d\n",
                            sta->scan_params.period, sta->scan_params.channel.channel, 
                            sta->scan_params.channel.band);
            if (idx >= buff_size) return;
            security = &(sta->security);
        } else {
            bss = &(map->vap_array[i].u.bss_info);
            idx += snprintf(&buff[idx], buff_size-idx, "ssid: %s\nenabled: %d\nshowSsid: %d\nisolation: %d\nmgmtPowerControl: %d\nbssMaxSta: %d\n",
                                    bss->ssid, bss->enabled, bss->showSsid, bss->isolation, bss->mgmtPowerControl, bss->bssMaxSta);
            if (idx >= buff_size) return;
            idx += snprintf(&buff[idx], buff_size-idx, "bssTransitionActivated: %d\nbrReportActivated: %d\nmac_filter_enable: %d\nmac_filter_mode: %d\n",
                                    bss->bssTransitionActivated, bss->nbrReportActivated, bss->mac_filter_enable, bss->mac_filter_mode);
            if (idx >= buff_size) return;
            idx += snprintf(&buff[idx], buff_size-idx, "brReportActivated: %d\nwmm_enabled: %d\nUAPSDEnabled: %d\nbeaconRate: %d\n",
                                    bss->nbrReportActivated, bss->wmm_enabled, bss->UAPSDEnabled, bss->beaconRate);
            if (idx >= buff_size) return;
            idx += snprintf(&buff[idx], buff_size-idx, "bssid: %02X:%02X:%02X:%02X:%02X:%02X\n",
                                    (unsigned int)bss->bssid[0], (unsigned int)bss->bssid[1], (unsigned int)bss->bssid[2],
                                    (unsigned int)bss->bssid[3], (unsigned int)bss->bssid[4], (unsigned int)bss->bssid[5]);
            if (idx >= buff_size) return;
            idx += snprintf(&buff[idx], buff_size-idx, "wmmNoAck: %d\nwepKeyLength: %d\nbssHotspot: %d\nwpsPushButton: %d\nbeaconRateCtl: %s\n",
                                    bss->wmmNoAck, bss->wepKeyLength, bss->bssHotspot, bss->wpsPushButton, bss->beaconRateCtl);
            if (idx >= buff_size) return;

            wps = &(bss->wps);
            
            idx += snprintf(&buff[idx], buff_size-idx, "WPS enable: %d\n", wps->enable);
            idx += snprintf(&buff[idx], buff_size-idx, "WPS methods: 0x%x\n", wps->methods);
            idx += snprintf(&buff[idx], buff_size-idx, "WPS PIN: %s\n", wps->pin);

            //TODO: add interworking

            security = &(bss->security);
        }

        idx += snprintf(&buff[idx], buff_size-idx, "security mode: %d\nencryption: %d\nmfp: %d\nwpa3_transition_disable: %d\n", 
                                        security->mode, security->encr, security->mfp, security->wpa3_transition_disable);
        if (idx >= buff_size) return;
        idx += snprintf(&buff[idx], buff_size-idx, "rekey_interval: %d\nstrict_rekey: %d\neapol_key_timeout: %d\neapol_key_retries: %d\n", 
                                        security->rekey_interval, security->strict_rekey, security->eapol_key_timeout,
                                        security->eapol_key_retries);
        if (idx >= buff_size) return;
        idx += snprintf(&buff[idx], buff_size-idx, "eap_identity_req_timeout: %d\neap_identity_req_retries: %d\neap_req_timeout: %d\n", 
                                        security->eap_identity_req_timeout, security->eap_identity_req_retries, security->eap_req_timeout);
        if (idx >= buff_size) return;
        idx += snprintf(&buff[idx], buff_size-idx, "eap_req_retries: %d\ndisable_pmksa_caching: %d\n", 
                                        security->eap_req_retries, security->disable_pmksa_caching);
        if (idx >= buff_size) return;

        switch (security->mode) {
            case wifi_security_mode_none:
                break;
            case wifi_security_mode_wep_64:
            case wifi_security_mode_wep_128:
                break;

            case wifi_security_mode_wpa_personal:
            case wifi_security_mode_wpa2_personal:
            case wifi_security_mode_wpa3_personal:
            case wifi_security_mode_wpa_wpa2_personal:
            case wifi_security_mode_wpa3_transition:
                idx += snprintf(&buff[idx], buff_size-idx, "key: %s\nkey type: %d\n", security->u.key.key, security->u.key.type);
                if (idx >= buff_size) return;
                break;

            case wifi_security_mode_wpa_enterprise:
            case wifi_security_mode_wpa2_enterprise:
            case wifi_security_mode_wpa3_enterprise:
            case wifi_security_mode_wpa_wpa2_enterprise:
                idx += snprintf(&buff[idx], buff_size-idx, "radius ip: %s\nradius port: %d\n radius key: %s\nradius identity: %s\n",
                    security->u.radius.ip, security->u.radius.port, security->u.radius.key, security->u.radius.identity);
                if (idx >= buff_size) return;
                idx += snprintf(&buff[idx], buff_size-idx, "radius s_ip: %s\nradius s_port: %d\n radius s_key: %s\nradius identity: %s\n",
                    security->u.radius.ip, security->u.radius.port, security->u.radius.key, security->u.radius.identity);
                if (idx >= buff_size) return;
                //TODO: add all radius settings
                break;

            default:
                break;
        }

    }
}

void wifiapi_printbssinfo(char *buff, unsigned int buff_size, wifi_bss_info_t *bss, UINT num_bss)
{
    unsigned int i, idx = 0;
    if (bss == NULL || num_bss == 0) {
        idx += snprintf(&buff[idx], buff_size-idx, "No network found\n");
        return;
    }
    idx += snprintf(&buff[idx], buff_size-idx, "Found %d networks\n\n", num_bss);
    if (idx >= buff_size) return;
    for (i=0; i<num_bss; i++) {
        idx += snprintf(&buff[idx], buff_size-idx, "ssid: '%s'\nbssid: %02X:%02X:%02X:%02X:%02X:%02X\n",
                                bss[i].ssid, bss[i].bssid[0], bss[i].bssid[1], bss[i].bssid[2],
                                bss[i].bssid[3], bss[i].bssid[4], bss[i].bssid[5]);
        if (idx >= buff_size) return;
        
        idx += snprintf(&buff[idx], buff_size-idx, "rssi: %d\ncaps: %x\nbeacon_int: %d\nfreq: %d\n\n",
                                        bss[i].rssi, bss[i].caps, bss[i].beacon_int, bss[i].freq);
        if (idx >= buff_size) return;
    }
}

static void wifiapi_handle_start_neighbor_scan(char **args, unsigned int num_args, char *result_buf,
    unsigned int result_buf_size)
{
    INT vap_index, scan_mode, dwell_time;
    UINT i, channels[32], chan_num = 0;

    vap_index = atoi(args[1]);
    scan_mode = atoi(args[2]);
    dwell_time = atoi(args[3]);

    if (vap_index < 0 || vap_index >= MAX_VAP) {
        snprintf(result_buf, result_buf_size, "Invalid vap index %d\n", vap_index);
        return;
    }

    for (i = 4; i < num_args; i++) {
        channels[chan_num] = atoi(args[i]);
        chan_num++;
    }

    if (wifi_hal_startNeighborScan(vap_index, scan_mode, dwell_time, chan_num,
        channels) != RETURN_OK) {
        snprintf(result_buf, result_buf_size, "Failed to start neighbor scan\n");
        return;
    }

    snprintf(result_buf, result_buf_size, "%s: OK", args[0]);
}

static void wifiapi_handle_neighbor_scan_status(char **args, unsigned int num_args,
    char *result_buf, int result_buf_size)
{
    wifi_neighbor_ap2_t *neighbor_ap_array;
    UINT i, output_array_size = 0;
    INT radio_index, len = 0;

    radio_index = atoi(args[1]);

    if (wifi_hal_getNeighboringWiFiStatus(radio_index, &neighbor_ap_array,
        &output_array_size) != RETURN_OK) {
        snprintf(result_buf, result_buf_size, "Failed to get neighbor scan results\n");
        return;
    }

    len += snprintf(result_buf, result_buf_size, "\n%s: number of results: %d\n\n", args[0],
        output_array_size);

    for (i = 0; i < output_array_size; i++) {
        if (len >= result_buf_size) {
            return;
        }

        len += snprintf(result_buf + len, result_buf_size - len, "ssid: %s\nbssid: %s\n"
            "mode: %s\nchannel: %u\nsignal strength: %d\nsecurity mode: %s\nencryption mode: %s\n"
            "frequency band: %s\nsupported standards: %s\noperating standards: %s\n"
            "operating bandwidth: %s\nbeacon period: %u\nnoise: %d\nbasic rates: %s\n"
            "supported data rates: %s\ndtim period: %u\nchannel utilization: %u\n\n",
            neighbor_ap_array[i].ap_SSID, neighbor_ap_array[i].ap_BSSID,
            neighbor_ap_array[i].ap_Mode, neighbor_ap_array[i].ap_Channel,
            neighbor_ap_array[i].ap_SignalStrength,
            neighbor_ap_array[i].ap_SecurityModeEnabled, neighbor_ap_array[i].ap_EncryptionMode,
            neighbor_ap_array[i].ap_OperatingFrequencyBand,
            neighbor_ap_array[i].ap_SupportedStandards, neighbor_ap_array[i].ap_OperatingStandards,
            neighbor_ap_array[i].ap_OperatingChannelBandwidth,
            neighbor_ap_array[i].ap_BeaconPeriod, neighbor_ap_array[i].ap_Noise,
            neighbor_ap_array[i].ap_BasicDataTransferRates,
            neighbor_ap_array[i].ap_SupportedDataTransferRates, neighbor_ap_array[i].ap_DTIMPeriod,
            neighbor_ap_array[i].ap_ChannelUtilization);
    }
}

static void wifiapi_handle_set_btm_request(char **args, unsigned int num_args,
    char *result_buf, int result_buf_size)
{
    INT vap_index;
    mac_address_t client_mac, candidate_mac;
    wifi_BTMRequest_t *btm_request = calloc(1, sizeof(wifi_BTMRequest_t));

    if (!btm_request) {
        snprintf(result_buf, result_buf_size, "Failed to allocate memory\n");
        return;
    }

    vap_index = atoi(args[1]);
    if (isVapRepurposed(vap_index)) {
        wifi_util_dbg_print(WIFI_CTRL, "%s:%d: wifi_api btm request rejected on vap_index:%d\n",
            __func__, __LINE__, vap_index);
        snprintf(result_buf, result_buf_size, "Steering is disabled for the repurposed VAP\n");
        free(btm_request);
        return;
    }
    str_to_mac_bytes(args[2], client_mac);
    str_to_mac_bytes(args[3], candidate_mac);

    bool disassoc_imminent = false;

    if (num_args > 4) {
        char *end_imminent = NULL;
        long v = strtol(args[4], &end_imminent, 10);
        if (end_imminent == args[4] || *end_imminent != '\0' || (v != 0 && v != 1)) {
            snprintf(result_buf, result_buf_size,
                "Invalid disassoc imminent value '%s' (expected 0 or 1)\n", args[4]);
            free(btm_request);
            return;
        }
        disassoc_imminent = (v == 1);
    }

    btm_request->requestMode = BTM_REQMODE_PREF_LIST_INCL |
        (disassoc_imminent ? BTM_REQMODE_DISASSOC_IMMINENT : 0);

    if (num_args > 5 && !disassoc_imminent) {
        snprintf(result_buf, result_buf_size,
            "Disassoc timer provided but disassoc imminent is 0; timer is only valid when imminent=1\n");
        free(btm_request);
        return;
    }

    if (disassoc_imminent && num_args > 5) {
        char *end = NULL;
        long t = strtol(args[5], &end, 10);
        if (end == args[5] || *end != '\0' || t < 0 || t > 65535) {
            snprintf(result_buf, result_buf_size,
                "Invalid disassoc timer value '%s' (expected 0-65535)\n", args[5]);
            free(btm_request);
            return;
        }
        btm_request->timer = (USHORT)t;
    } else {
        btm_request->timer = 0;
    }

    /* Keep validityInterval at its default (0) unless it is explicitly exposed via CLI. */
    btm_request->validityInterval = 0;
    btm_request->numCandidates = 1;
    memcpy(&btm_request->candidates[0].bssid, &candidate_mac, sizeof(mac_address_t));

    if (wifi_hal_setBTMRequest(vap_index, client_mac, btm_request) != WIFI_HAL_SUCCESS) {
        snprintf(result_buf, result_buf_size, "Failed to send BTM request\n");
        free(btm_request);
        return;
    }

    snprintf(result_buf, result_buf_size, "%s: OK", args[0]);
    free(btm_request);
}

static void wifiapi_handle_set_rm_beacon_request(char **args, unsigned int num_args,
    char *result_buf, int result_buf_size)
{
    INT vap_index;
    mac_address_t peer_mac, bssid;
    UCHAR diag_token = 0;
    wifi_BeaconRequest_t beacon_req = {};

    vap_index = atoi(args[1]);
    str_to_mac_bytes(args[2], peer_mac);
    str_to_mac_bytes(args[3], bssid);

    memcpy(&beacon_req.bssid, &bssid, sizeof(mac_address_t));

    if (wifi_hal_setRMBeaconRequest(vap_index, peer_mac, &beacon_req,
        &diag_token) != WIFI_HAL_SUCCESS) {
        snprintf(result_buf, result_buf_size, "Failed to send RM beacon request\n");
        return;
    }

    snprintf(result_buf, result_buf_size, "%s: OK", args[0]);
}

static void wifiapi_handle_set_neighbor_reports(char **args, unsigned int num_args,
    char *result_buf, int result_buf_size)
{
    INT vap_index;
    UINT num_neigbor_reports;
    mac_address_t bssid;
    wifi_NeighborReport_t neighbor_report = {};

    vap_index = atoi(args[1]);
    str_to_mac_bytes(args[2], bssid);

    num_neigbor_reports = 1;

    memcpy(&neighbor_report.bssid, &bssid, sizeof(mac_address_t));

    if (wifi_hal_setNeighborReports(vap_index, num_neigbor_reports,
        &neighbor_report) != WIFI_HAL_SUCCESS) {
        snprintf(result_buf, result_buf_size, "Failed to set neighbor report\n");
        return;
    }

    snprintf(result_buf, result_buf_size, "%s: OK", args[0]);
}

static void wifiapi_handle_config_neighbor_reports(char **args, unsigned int num_args,
    char *result_buf, int result_buf_size)
{
    INT vap_index, neighbor_rep_enable, auto_reply;

    vap_index = atoi(args[1]);
    neighbor_rep_enable = atoi(args[2]);
    auto_reply = atoi(args[3]);

    if (wifi_hal_configNeighborReports(vap_index, neighbor_rep_enable,
        auto_reply) != WIFI_HAL_SUCCESS) {
        snprintf(result_buf, result_buf_size, "Failed to config neighbor report\n");
        return;
    }

    snprintf(result_buf, result_buf_size, "%s: OK", args[0]);
}

static void wifiapi_handle_hal_get_radio_temperature(char **args, unsigned int num_args,
    char *result_buf, int result_buf_size)
{
    INT radio_index = atoi(args[1]);
    INT len = 0;
    wifi_monitor_t *mon_data = (wifi_monitor_t *)get_wifi_monitor();
    wifi_radioTemperature_t *radioTemperatureStats = NULL;
    wifi_radio_operationParam_t* radioOperation = NULL;

    if ((radio_index < 0) || (radio_index >= (INT)getNumberRadios())) {
        snprintf(result_buf, result_buf_size, "%s:%d Invalid radio index : %d\n", __func__,__LINE__, radio_index);
        return;
    }

    if (mon_data->radio_presence[radio_index] == false) {
        snprintf(result_buf, result_buf_size, "%s:%d radio_presence is false for radio : %d\n", __func__,__LINE__, radio_index);
        return;
    }
    radioOperation = getRadioOperationParam(radio_index);
    if (radioOperation == NULL) {
        wifi_util_error_print(WIFI_MON, "%s:%d radioOperationParam is NULL for radio_index : %d\n",__func__,__LINE__, radio_index);
        snprintf(result_buf, result_buf_size, "%s:%d radioOperationParam is NULL for radio_index : %d\n", __func__,__LINE__, radio_index);
        return;
    }

    radioTemperatureStats = (wifi_radioTemperature_t *)calloc(1, sizeof(wifi_radioTemperature_t));
    if (radioTemperatureStats == NULL) {
        snprintf(result_buf, result_buf_size, "%s:%d Failed to alloc memory for the radio : %d\n", __func__,__LINE__, radio_index);
        return;
    }

    memset(radioTemperatureStats, 0, sizeof(wifi_radioTemperature_t));

    if (radioOperation->enable == true) {
        if(wifi_hal_getRadioTemperature(radio_index, radioTemperatureStats) != RETURN_OK){
            snprintf(result_buf, result_buf_size, "Failed to get radio temperature\n");
            if (radioTemperatureStats != NULL){
                free(radioTemperatureStats);
                radioTemperatureStats = NULL;
            }
            return;
        }

        len += snprintf(result_buf + len, result_buf_size - len, "radio_data temperature %u", radioTemperatureStats->radio_Temperature);
    }
    if (radioTemperatureStats != NULL){
        free(radioTemperatureStats);
        radioTemperatureStats = NULL;
    }

}

static void wifiapi_handle_get_radio_channel_stats(char **args, unsigned int num_args,
    char *result_buf, int result_buf_size)
{

    wifi_channelStats_t *chan_stats = NULL;
    wifi_monitor_t *mon_data = (wifi_monitor_t *)get_wifi_monitor();
    unsigned int chan_count = 0;
    wifi_radio_capabilities_t *wifi_cap = NULL;
    int   num_channels = 0;
    int channels[64] = {0};
    wifi_radio_operationParam_t* radioOperation = NULL;
    INT radio_index, len = 0;

    radio_index = atoi(args[1]);

    if (mon_data->radio_presence[radio_index] == false) {
        snprintf(result_buf, result_buf_size, "%s:%d radio_presence is false for radio : %d\n", __func__,__LINE__, radio_index);
        return;
    }

    radioOperation = getRadioOperationParam(radio_index);
    if (radioOperation == NULL) {
        snprintf(result_buf, result_buf_size, "%s:%d NULL radioOperation pointer for radio : %d\n", __func__,__LINE__, radio_index);
        return;
    }

    wifi_cap = getRadioCapability(radio_index);

    if (get_allowed_channels(radioOperation->band, wifi_cap, channels, &num_channels, radioOperation->DfsEnabled) != RETURN_OK) {
        snprintf(result_buf, result_buf_size, "%s:%d get allowed channels failed for the radio : %d\n", __func__,__LINE__, radio_index);
        return;
    }

    chan_stats = (wifi_channelStats_t *) calloc(num_channels, sizeof(wifi_channelStats_t));
    if (chan_stats == NULL) {
        snprintf(result_buf, result_buf_size, "%s:%d Failed to alloc memory for the radio : %d\n", __func__,__LINE__, radio_index);
        return;
    }

    for (chan_count = 0; chan_count < (unsigned int)num_channels; chan_count++) {
        chan_stats[chan_count].ch_number = channels[chan_count];
        chan_stats[chan_count].ch_in_pool= TRUE;
    }

    if (wifi_getRadioChannelStats(radio_index, chan_stats, chan_count) != RETURN_OK) {
        snprintf(result_buf, result_buf_size, "Failed to get radio channel stats\n");
        goto err;
    }
    for (unsigned int i = 0; i < chan_count; i++) {
        if (len >= result_buf_size) {
            goto err;
        }
        len += snprintf(result_buf + len, result_buf_size - len, "channel: %d noise: %d ch_radar_noise: %d "
            "ch_max_80211_rssi: %d ch_non_80211_noise:%d ch_utilization: %d "
            "ch_utilization_total: %llu ch_utilization_busy: %llu ch_utilization_busy_tx: %llu "
            "ch_utilization_busy_rx: %llu ch_utilization_busy_self: %llu "
            "ch_utilization_busy_ext: %llu\n",
            chan_stats[i].ch_number, chan_stats[i].ch_noise,
            chan_stats[i].ch_radar_noise, chan_stats[i].ch_max_80211_rssi,
            chan_stats[i].ch_non_80211_noise, chan_stats[i].ch_utilization,
            chan_stats[i].ch_utilization_total, chan_stats[i].ch_utilization_busy,
            chan_stats[i].ch_utilization_busy_tx, chan_stats[i].ch_utilization_busy_rx,
            chan_stats[i].ch_utilization_busy_self, chan_stats[i].ch_utilization_busy_ext);
    }
err:
    if (NULL != chan_stats) {
        free(chan_stats);
        chan_stats = NULL;
    }
}

static void wifiapi_handle_get_ApAssocDeviceDiagnosticResult(char **args, unsigned int num_args,
     char *result_buf, int result_buf_size)
{
        sta_key_t sta_key;
	sta_key_t mld_sta_key;
	int vap_index;
	 vap_index = atoi(args[1]);
	 wifi_associated_dev3_t *dev_array = NULL;
	 unsigned int num_devs = 0;
		if (wifi_getApAssociatedDeviceDiagnosticResult3(vap_index, &dev_array, &num_devs) != RETURN_OK) {
          snprintf(result_buf, result_buf_size, "Failed to get AP Associated Device Diagnostic Result\n");
	     if (dev_array != NULL) {
             free(dev_array);
             dev_array = NULL;
         }
         return;
      }
    if (dev_array == NULL) {
        snprintf(result_buf, result_buf_size, "Error: dev_array is NULL\n");
        return;
    }
		char* to_sta_key(uint8_t *mac_address, sta_key_t sta_key) {
    snprintf(sta_key, STA_KEY_LEN, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac_address[0], mac_address[1], mac_address[2],
             mac_address[3], mac_address[4], mac_address[5]);
    return sta_key;
}
      snprintf(result_buf, result_buf_size, "diag result: number of devs: %d\n", num_devs);
      for (unsigned int i = 0; i < num_devs; i++) {
              snprintf(result_buf, result_buf_size,
	          "\ncli_MACAddress: %s cli_MLDAddr: %s cli_MLDEnable: %d cli_AuthenticationState: %d"
              " cli_LastDataDownlinkRate: %d cli_LastDataUplinkRate: %d cli_SignalStrength: %d"
              " cli_Retransmissions: %d cli_Active: %d cli_OperatingStandard: %s"
              " cli_OperatingChannelBandwidth: %s cli_SNR: %d cli_InterferenceSources: %s"
              " cli_DataFramesSentAck: %lu cli_DataFramesSentNoAck: %lu cli_BytesSent: %lu"
              " cli_BytesReceived: %lu cli_RSSI: %d cli_MinRSSI: %d cli_MaxRSSI: %d"
              " cli_Disassociations: %d cli_AuthenticationFailures: %d cli_Associations: %llu"
              " cli_PacketsSent: %lu cli_PacketsReceived: %lu cli_ErrorsSent: %lu"
              " cli_RetransCount: %lu cli_FailedRetransCount: %lu cli_RetryCount: %lu"
              " cli_MultipleRetryCount: %lu cli_MaxDownlinkRate: %d cli_MaxUplinkRate: %d"
              " cli_capableNumSpatialStreams: %d cli_activeNumSpatialStreams: %d cli_TxFrames: %llu cli_RxRetries: %llu"
              " cli_RxErrors: %llu\n",
              to_sta_key(dev_array[i].cli_MACAddress, sta_key),
              to_sta_key(dev_array[i].cli_MLDAddr, mld_sta_key), dev_array[i].cli_MLDEnable,
              dev_array[i].cli_AuthenticationState, dev_array[i].cli_LastDataDownlinkRate,
              dev_array[i].cli_LastDataUplinkRate, dev_array[i].cli_SignalStrength,
              dev_array[i].cli_Retransmissions, dev_array[i].cli_Active,
              dev_array[i].cli_OperatingStandard, dev_array[i].cli_OperatingChannelBandwidth,
              dev_array[i].cli_SNR, dev_array[i].cli_InterferenceSources,
              dev_array[i].cli_DataFramesSentAck, dev_array[i].cli_DataFramesSentNoAck,
              dev_array[i].cli_BytesSent, dev_array[i].cli_BytesReceived, dev_array[i].cli_RSSI,
              dev_array[i].cli_MinRSSI, dev_array[i].cli_MaxRSSI, dev_array[i].cli_Disassociations,
              dev_array[i].cli_AuthenticationFailures, dev_array[i].cli_Associations,
              dev_array[i].cli_PacketsSent, dev_array[i].cli_PacketsReceived,
              dev_array[i].cli_ErrorsSent, dev_array[i].cli_RetransCount,
              dev_array[i].cli_FailedRetransCount, dev_array[i].cli_RetryCount,
              dev_array[i].cli_MultipleRetryCount, dev_array[i].cli_MaxDownlinkRate,
              dev_array[i].cli_MaxUplinkRate, dev_array[i].cli_capableNumSpatialStreams,
              dev_array[i].cli_activeNumSpatialStreams,
              dev_array[i].cli_TxFrames, dev_array[i].cli_RxRetries, dev_array[i].cli_RxErrors);
      }
      if (dev_array != NULL) {
        free(dev_array);
        dev_array = NULL;
    }
}

void process_wifiapi_command(char *command, unsigned int len)
{
    char input[1024];
    unsigned int num_args = 0, i, found = 0, ret;
    unsigned int radio_index = 0, vap_index, vap_array_index = 0;
    char *args[10];
    char *str;
    char *saveptr = NULL;
    static char buff[10024];

    webconfig_t *config;
    webconfig_subdoc_data_t *data = NULL;
    wifi_mgr_t *mgr = (wifi_mgr_t *)get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    FILE *json_file;
    struct stat st;
    size_t bytes_read;
    char *raw = NULL;
    wifi_vap_info_map_t *vap_map;
    rdk_wifi_radio_t *radio;
    wifi_vap_info_t *vap_info;
#ifndef LINUX_VM_PORT
    rdk_wifi_vap_info_t *rdk_vap_info;
#endif
    
    if (len >= sizeof(input)) {
        snprintf(buff, sizeof(buff), "wifi_api2: Error - Command too long (max %zu bytes)\n", sizeof(input) - 1);
        goto publish;
    }

    memset(input, 0, sizeof(input));
    memcpy(input, command, len);
    input[len] = '\0';
    str = strtok_r(input, " ", &saveptr);
    while (str != NULL && num_args < 10) {
        args[num_args] = str;
        num_args++;
        str = strtok_r(NULL, " ", &saveptr);
    }

    if (num_args == 0) {
        snprintf(buff, sizeof(buff), "wifi_api2: Error - No command specified\n");
        goto publish;
    }

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,"%s:%d: Failed to allocate memory\n", __func__, __LINE__);
        return;
    }
    memset(data, 0, sizeof(webconfig_subdoc_data_t));

    for (i=0; i < (sizeof(wifi_api_list)/sizeof(struct hal_api_info)); i++) {
        if (strcmp(args[0], wifi_api_list[i].name) == 0) {
            if ((num_args-1 < wifi_api_list[i].num_args)) {
                snprintf(buff, sizeof(buff), "wifi_api2: Error - Invalid number of arguments\nhelp: %s %s\n", 
                                wifi_api_list[i].name, wifi_api_list[i].help);
                goto publish;
            } else {
                found = 1;
                break;
            }
        }
    }
    if (found == 0) {
        snprintf(buff, sizeof(buff), "wifi_api2: Invalid API '%s'", args[0]);
        goto publish;
    }

    if (strcmp(args[0], "wifi_setRadioOperatingParameters")==0) {
        //check radio_index
        radio_index = strtol(args[1], NULL, 10);
        if (radio_index > getNumberRadios()-1) {
            snprintf(buff, sizeof(buff), "%s: Invalid radio index (%u)", args[0], radio_index);
            goto publish;
        }
        //read file - json
        json_file = fopen(args[2], "rb");
        if( json_file == NULL) {
            snprintf(buff, sizeof(buff), "%s: failed to open file '%s'", args[0], args[2]);
            goto publish;
        }

        if (fstat(fileno(json_file), &st) != 0 || !S_ISREG(st.st_mode)) {
            snprintf(buff, sizeof(buff), "%s: invalid input file type '%s'", args[0], args[2]);
            fclose(json_file);
            goto publish;
        }

        if (st.st_size <= 0) {
            snprintf(buff, sizeof(buff), "%s: invalid content size (%ld). file '%s'", args[0], (long)st.st_size, args[2]);
            fclose(json_file);
            goto publish;
        }

        raw = malloc((size_t)st.st_size + 1);
        if(raw == NULL) {
            snprintf(buff, sizeof(buff), "%s: failed to allocate memory", args[0]);
            fclose(json_file);
            goto publish;
        }
        memset(raw, 0, (size_t)st.st_size + 1);

        bytes_read = fread(raw,1, (size_t)st.st_size, json_file);
        fclose(json_file);
        if (bytes_read != (size_t)st.st_size) {
            snprintf(buff, sizeof(buff), "%s: failed to read complete file '%s'", args[0], args[2]);
            goto publish;
        }
        raw[bytes_read] = '\0';

        //webconfig decode
        config = &ctrl->webconfig;

        if (webconfig_decode(config, data, raw) == webconfig_error_none) {
            if (data->type != webconfig_subdoc_type_wifiapiradio) {
                snprintf(buff, sizeof(buff), "%s: invalid configuration format. type %d", args[0], data->type);
                goto publish;
            }
        } else {
            snprintf(buff, sizeof(buff), "%s: invalid configuration format", args[0]);
            goto publish;
        }
        if (data->u.decoded.radios[radio_index].name[0] == '\0') {
            snprintf(buff, sizeof(buff), "%s: radio name in the configuration does not match radio index", args[0]);
            goto publish;
        }
        //validation and check for changes?
        //call hal_api
        ret = wifi_hal_setRadioOperatingParameters(radio_index, &(data->u.decoded.radios[radio_index].oper));
        if (ret != RETURN_OK) {
            snprintf(buff, sizeof(buff), "%s: wifi_hal_setRadioOperatingParameters failed", args[0]);
            goto publish;
        }
        //update db/global memory
#ifndef LINUX_VM_PORT
        get_wifidb_obj()->desc.update_radio_cfg_fn(radio_index, &(data->u.decoded.radios[radio_index].oper),
            &(data->u.decoded.radios[radio_index].feature));
#endif
        //update result
        wifiapi_printradioconfig(buff, sizeof(buff), &(data->u.decoded.radios[radio_index].oper));


    } else if (strcmp(args[0], "wifi_getRadioOperatingParameters")==0) {
        //check radio_index
        radio_index = strtol(args[1], NULL, 10);
        if (radio_index > getNumberRadios()-1) {
            snprintf(buff, sizeof(buff), "%s: Invalid radio index (%u)", args[0], radio_index);
            goto publish;
        }
        //call hal_api
        //ret = wifi_hal_getRadioOperatingParameters(radio_index, &data->u.decoded.radios[radio_index]);
        //if (ret != RETURN_OK) {
        //    sprintf(buff, "%s: wifi_hal_getRadioOperatingParameters failed", args[0]);
        //}
        //update result
        //wifiapi_printradioconfig(buff, sizeof(buff), &(data->u.decoded.radios[radio_index].oper));
        wifiapi_printradioconfig(buff, sizeof(buff), &(mgr->radio_config[radio_index].oper));

    } else if (strcmp(args[0], "wifi_createVAP")==0) {
        //check radio_index
        radio_index = strtol(args[1], NULL, 10);
        if (radio_index > getNumberRadios()-1) {
            snprintf(buff, sizeof(buff), "%s: Invalid radio index (%u)", args[0], radio_index);
            goto publish;
        }
        //read file - json
        json_file = fopen(args[2], "rb");
        if( json_file == NULL) {
            snprintf(buff, sizeof(buff), "%s: failed to open file '%s'", args[0], args[2]);
            goto publish;
        }

        if (fstat(fileno(json_file), &st) != 0 || !S_ISREG(st.st_mode)) {
            snprintf(buff, sizeof(buff), "%s: invalid input file type '%s'", args[0], args[2]);
            fclose(json_file);
            goto publish;
        }

        if (st.st_size <= 0) {
            snprintf(buff, sizeof(buff), "%s: invalid content size (%ld). file '%s'", args[0], (long)st.st_size, args[2]);
            fclose(json_file);
            goto publish;
        }

        raw = malloc((size_t)st.st_size + 1);
        if(raw == NULL) {
            snprintf(buff, sizeof(buff), "%s: failed to allocate memory", args[0]);
            fclose(json_file);
            goto publish;
        }
        memset(raw, 0, (size_t)st.st_size + 1);

        bytes_read = fread(raw, 1, (size_t)st.st_size, json_file);
        fclose(json_file);
        if (bytes_read != (size_t)st.st_size) {
            snprintf(buff, sizeof(buff), "%s: failed to read complete file '%s'", args[0], args[2]);
            goto publish;
        }
        raw[bytes_read] = '\0';

        //webconfig decode
        config = &ctrl->webconfig;

        if (webconfig_decode(config, data, raw) == webconfig_error_none) {
            if (data->type != webconfig_subdoc_type_wifiapivap) {
                snprintf(buff, sizeof(buff), "%s: invalid configuration format. type %d", args[0], data->type);
                goto publish;
            }
        } else {
            snprintf(buff, sizeof(buff), "%s: invalid configuration format", args[0]);
            goto publish;
        }
        radio = &data->u.decoded.radios[radio_index];
        vap_map = &radio->vaps.vap_map;
        vap_info = &vap_map->vap_array[0];
        if (vap_info->vap_name[0] == '\0') {
            snprintf(buff, sizeof(buff), "%s: vap names in the configuration does not match radio index", args[0]);
            goto publish;
        }
        //call hal_api
        for (i = 0; i < vap_map->num_vaps; i++) {
            if (isVapRepurposed(vap_map->vap_array[i].vap_index)) {
                wifi_util_dbg_print(WIFI_CTRL, "%s:%d: wifi_api %s rejected on vap_index:%d\n",
                    __func__, __LINE__, args[0], vap_map->vap_array[i].vap_index);
                snprintf(buff, sizeof(buff),
                    "%s: repurposed VAP is controlled by private configuration", args[0]);
                goto publish;
            }
        }
        if (wifi_hal_createVAP(radio_index, vap_map) != RETURN_OK) {
            snprintf(buff, sizeof(buff), "%s: wifi_hal_createVAP failed", args[0]);
            goto publish;
        }

        // write the value to database
#ifndef LINUX_VM_PORT
        for (i=0; i < vap_map->num_vaps; i++) {
            vap_info = &vap_map->vap_array[i];
            rdk_vap_info = &radio->vaps.rdk_vap_array[i];
            get_wifidb_obj()->desc.update_wifi_vap_info_fn(vap_info->vap_name, vap_info, rdk_vap_info);
            if (isVapSTAMesh(vap_info->vap_index)) {
                get_wifidb_obj()->desc.update_wifi_security_config_fn(vap_info->vap_name,&vap_info->u.sta_info.security);
            } else {
                get_wifidb_obj()->desc.update_wifi_interworking_cfg_fn(vap_info->vap_name, &vap_info->u.bss_info.interworking);
                get_wifidb_obj()->desc.update_wifi_security_config_fn(vap_info->vap_name, &vap_info->u.bss_info.security);
            }
        }
#endif
        //update result
        wifiapi_printvapconfig(buff, sizeof(buff), vap_map);


    } else if (strcmp(args[0], "wifi_getRadioVapInfoMap")==0) {
        //check radio_index
        radio_index = strtol(args[1], NULL, 10);
        if (radio_index > getNumberRadios()-1) {
            snprintf(buff, sizeof(buff), "%s: Invalid radio index (%u)", args[0], radio_index);
            goto publish;
        }
        //call hal_api
        
        //update result
        wifiapi_printvapconfig(buff, sizeof(buff), &(mgr->radio_config[radio_index].vaps.vap_map));
    } else if (strcmp(args[0], "wifi_connect")==0) {
        wifi_bss_info_t bss;
        //check vap_index
        vap_index = strtol(args[1], NULL, 10);
        if (vap_index >= mgr->hal_cap.wifi_prop.numRadios*MAX_NUM_VAP_PER_RADIO) {
            snprintf(buff, sizeof(buff), "%s: Invalid ap index (%u)", args[0], vap_index);
            goto publish;
        }
        get_vap_and_radio_index_from_vap_instance(&((wifi_mgr_t *)get_wifimgr_obj())->hal_cap.wifi_prop, (uint8_t)vap_index, (uint8_t *)&radio_index, (uint8_t *)&vap_array_index);
        if(mgr->radio_config[radio_index].vaps.vap_map.vap_array[vap_array_index].vap_mode != wifi_vap_mode_sta) {
            snprintf(buff, sizeof(buff), "%s: ap index is not station(%u)", args[0], vap_index);
            goto publish;
        }
        if (num_args == 5) {
            sscanf(args[2], "%02x:%02x:%02x:%02x:%02x:%02x",
                    (unsigned int *)&bss.bssid[0], (unsigned int *)&bss.bssid[1], (unsigned int *)&bss.bssid[2],
                    (unsigned int *)&bss.bssid[3], (unsigned int *)&bss.bssid[4], (unsigned int *)&bss.bssid[5]);
            snprintf(bss.ssid, sizeof(bss.ssid), "%s", args[3]);
            bss.freq = strtol(args[4], NULL, 10);
            //call hal api
            if (wifi_hal_connect(vap_index, &bss) != RETURN_OK) {
                snprintf(buff, sizeof(buff), "%s: wifi_hal_connect failed", args[0]);
                goto publish;
            }
        } else {
            //call hal api
            if (wifi_hal_connect(vap_index, NULL) != RETURN_OK) {
                snprintf(buff, sizeof(buff), "%s: wifi_hal_connect failed", args[0]);
                goto publish;
            }
        }
        snprintf(buff, sizeof(buff), "%s: OK", args[0]);
    } else if (strcmp(args[0], "wifi_disconnect")==0) {
        //check vap_index
        vap_index = strtol(args[1], NULL, 10);
        if (vap_index >= mgr->hal_cap.wifi_prop.numRadios*MAX_NUM_VAP_PER_RADIO) {
            snprintf(buff, sizeof(buff), "%s: Invalid ap index (%u)", args[0], vap_index);
            goto publish;
        }
        get_vap_and_radio_index_from_vap_instance(&mgr->hal_cap.wifi_prop, (uint8_t)vap_index, (uint8_t *)&radio_index, (uint8_t *)&vap_array_index);
        if(mgr->radio_config[radio_index].vaps.vap_map.vap_array[vap_array_index].vap_mode != wifi_vap_mode_sta) {
            snprintf(buff, sizeof(buff), "%s: ap index is not station(%u). r %u va %u mode %d", args[0], vap_index, radio_index, vap_array_index, mgr->radio_config[radio_index].vaps.vap_map.vap_array[vap_array_index].vap_mode);
            goto publish;
        }
        //call hal api
        if (wifi_hal_disconnect(vap_index) != RETURN_OK) {
            snprintf(buff, sizeof(buff), "%s: wifi_hal_disconnect failed", args[0]);
            goto publish;
        }
        snprintf(buff, sizeof(buff), "%s: OK", args[0]);
    } else if (strcmp(args[0], "wifi_getStationCapability")==0) {
        snprintf(buff, sizeof(buff), "%s: Not implemented", args[0]);
    } else if (strcmp(args[0], "wifi_getScanResults")==0) {
        wifi_bss_info_t *bss;
        UINT num_bss;
        //check radio_index
        radio_index = strtol(args[1], NULL, 10);
        if (radio_index > getNumberRadios()-1) {
            snprintf(buff, sizeof(buff), "%s: Invalid radio index (%u)", args[0], radio_index);
            goto publish;
        }
        if (wifi_hal_getScanResults(radio_index, NULL, &bss, &num_bss) != RETURN_OK) {
            snprintf(buff, sizeof(buff), "%s: wifi_hal_getScanResults failed", args[0]);
            goto publish;
        }
        wifiapi_printbssinfo(buff, sizeof(buff), bss, num_bss);
        
    } else if (strcmp(args[0], "wifi_getStationStats")==0) {
    } else if (strcmp(args[0], "wifi_startScan")==0) {
        //check radio_index
        radio_index = strtol(args[1], NULL, 10);
        if (radio_index > getNumberRadios()-1) {
            snprintf(buff, sizeof(buff), "%s: Invalid radio index (%u)", args[0], radio_index);
            goto publish;
        }
        if (wifi_hal_startScan(radio_index, WIFI_RADIO_SCAN_MODE_ONCHAN, 0, 0, NULL) != RETURN_OK) {
            snprintf(buff, sizeof(buff), "%s: wifi_hal_startScan failed", args[0]);
            goto publish;
        }
        snprintf(buff, sizeof(buff), "%s: OK", args[0]);
    } else if (strcmp(args[0], "wifi_startNeighborScan") == 0) {
        wifiapi_handle_start_neighbor_scan(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_getNeighboringWiFiStatus") == 0) {
        wifiapi_handle_neighbor_scan_status(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_setBTMRequest") == 0) {
        wifiapi_handle_set_btm_request(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_setRMBeaconRequest") == 0) {
        wifiapi_handle_set_rm_beacon_request(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_setNeighborReports") == 0) {
        wifiapi_handle_set_neighbor_reports(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_configNeighborReports") == 0) {
        wifiapi_handle_config_neighbor_reports(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_hal_getRadioTemperature") == 0) {
        wifiapi_handle_hal_get_radio_temperature(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_getRadioChannelStats") == 0) {
        wifiapi_handle_get_radio_channel_stats(args, num_args, buff, sizeof(buff));
    } else if (strcmp(args[0], "wifi_getApAssociatedDeviceDiagnosticResult3") == 0) {
        wifiapi_handle_get_ApAssocDeviceDiagnosticResult(args, num_args, buff, sizeof(buff));
    }
    else {
        unsigned int idx = 0;
        idx += snprintf(&buff[idx], sizeof(buff)-idx, "wifi_api2: Invalid API '%s'\nSupported APIs:\n", args[0]);
        if (idx >= sizeof(buff)) goto publish;
        for (i=0; i < (sizeof(wifi_api_list)/sizeof(struct hal_api_info)); i++) {
            idx += snprintf(&buff[idx], sizeof(buff)-idx, "%s\n", wifi_api_list[i].name);
            if (idx >= sizeof(buff)) goto publish;
        }
    }

publish:
    ctrl->wifiapi.result = buff;
    wifiapi_result_publish();
    if (raw != NULL) {
        free(raw);
    }
    webconfig_data_free(data);
    free(data);
    data = NULL;
    return;
}
