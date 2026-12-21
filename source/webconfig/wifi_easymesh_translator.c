/* ************************************************************************************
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
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdbool.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <ifaddrs.h>  // Include the header file for struct ifaddrs
#include <netinet/in.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>
#include <linux/if_link.h>
#include <arpa/inet.h>
#include <math.h>
#include <cjson/cJSON.h>
#include "wifi_webconfig.h"
#include "ctype.h"
#include "wifi_ctrl.h"
#include "wifi_util.h"
#include "schema.h"
#include "schema_gen.h"
#include "webconfig_external_proto.h"
#include "common/ieee802_11_defs.h"

// static member to store the subdoc
static webconfig_subdoc_data_t  webconfig_easymesh_data;
/* global pointer to webconfig subdoc encoded data to avoid memory loss when passing data to  */
static char *webconfig_easymesh_raw_data_ptr = NULL;

static wifi_radio_capabilities_t *
get_radio_cap_from_radio_index(wifi_platform_property_t *wifi_prop,
    unsigned int radio_index)
{
    unsigned int i;

    if (wifi_prop == NULL) {
        return NULL;
    }

    for (i = 0; i < wifi_prop->numRadios; i++) {
        if (wifi_prop->radiocap[i].rdk_radio_index == radio_index) {
            return &wifi_prop->radiocap[i];
        }
    }

    return NULL;
}

void convert_vap_name_to_hault_type(em_haul_type_t *haultype, char *vapname)
{
        if (strncmp("private_ssid", vapname, strlen("private_ssid")) == 0) {
                *haultype = em_haul_type_fronthaul;
        } else if (strncmp("hotspot", vapname, strlen("hotspot")) == 0) {
                *haultype = em_haul_type_hotspot;
        } else if (strncmp("iot_ssid", vapname, strlen("iot_ssid")) == 0) {
                *haultype = em_haul_type_iot;
        } else if (strncmp("lnf_radius", vapname, strlen("lnf_radius")) == 0) {
                *haultype = em_haul_type_configurator;
        } else if (strncmp("lnf_psk", vapname, strlen("lnf_psk")) == 0) {
                *haultype = em_haul_type_configurator;
        } else if (strncmp("mesh_backhaul", vapname, strlen("mesh_backhaul")) == 0) {
                *haultype = em_haul_type_backhaul;
        } else if (strncmp("mesh_sta", vapname, strlen("mesh_sta")) == 0) {
                *haultype = em_haul_type_backhaul;
        }
}

unsigned int translate_auth_type_from_easymesh(unsigned int authtype)
{
    switch (authtype) {
        case EM_AUTH_OPEN:
            return wifi_security_mode_none;

        case EM_AUTH_WPAPSK:
            return wifi_security_mode_wpa_personal;

        case EM_AUTH_WPA2PSK:
            return wifi_security_mode_wpa2_personal;

        case EM_AUTH_WPA:
            return wifi_security_mode_wpa_enterprise;

        case EM_AUTH_WPA2:
            return wifi_security_mode_wpa2_enterprise;

        case EM_AUTH_ENHANCED_OPEN:
            return wifi_security_mode_enhanced_open;

        case EM_AUTH_WPA3_PERSONAL:
            return wifi_security_mode_wpa3_personal;

        case EM_AUTH_WPA3_TRANSITION:
            return wifi_security_mode_wpa3_transition;

        default:
            return wifi_security_mode_wpa3_personal;
    }
}

/* Apply the M2 derived security settings shared by the AP and mesh STA
   branches. The union is read as RADIUS settings for the open modes (None,
   Enhanced Open) and the enterprise modes, and as the key otherwise. */
static void update_security_from_easymesh(wifi_vap_security_t *security, const char *password)
{
    switch (security->mode) {
        case wifi_security_mode_none:
            memset(&security->u, 0, sizeof(security->u));
            security->encr = wifi_encryption_none;
            break;
        case wifi_security_mode_enhanced_open:
            /* OWE encrypts with AES and requires PMF. */
            memset(&security->u, 0, sizeof(security->u));
            security->encr = wifi_encryption_aes;
            security->mfp = wifi_mfp_cfg_required;
            break;
        case wifi_security_mode_wpa_enterprise:
        case wifi_security_mode_wpa_wpa2_enterprise:
        case wifi_security_mode_wpa2_enterprise:
        case wifi_security_mode_wpa3_enterprise:
            /* RADIUS settings live in the union and M2 carries none; keep them. */
            if (!is_valid_encr_for_mode(security->mode, security->encr)) {
                security->encr = wifi_encryption_aes;
            }
            break;
        default:
            memset(&security->u, 0, sizeof(security->u));
            snprintf(security->u.key.key, sizeof(security->u.key.key), "%s", password);
            if (!is_valid_encr_for_mode(security->mode, security->encr)) {
                security->encr = wifi_encryption_aes;
            }
            /* Clear a PMF requirement left over from a previous WPA3 mode. */
            security->mfp = wifi_mfp_cfg_disabled;
            break;
    }
    /* PMF is required in the pure WPA3 modes but stays optional in transition
       mode so that WPA2 clients can still associate. */
    if (security->mode == wifi_security_mode_wpa3_transition) {
        security->mfp = wifi_mfp_cfg_optional;
    } else if (security->mode == wifi_security_mode_wpa3_personal ||
               security->mode == wifi_security_mode_wpa3_enterprise) {
        security->mfp = wifi_mfp_cfg_required;
    }
}

#ifdef EM_APP
// the ap metrics report decoder mallocs per-vap sta arrays into the decoded
// params (see decode_em_ap_metrics_report_object); webconfig_data_free only
// frees u.encoded.raw, so they must be freed here after translation
static void webconfig_easymesh_free_ap_metrics_report(webconfig_subdoc_data_t *data)
{
    webconfig_subdoc_decoded_data_t *decoded = &data->u.decoded;
    int i, j;

    if (data->type != webconfig_subdoc_type_em_ap_metrics_report) {
        return;
    }

    for (i = 0; i < MAX_NUM_RADIOS; i++) {
        for (j = 0; j < MAX_NUM_VAP_PER_RADIO; j++) {
            em_vap_metrics_t *vap_report = &decoded->em_ap_metrics_report.radio_reports[i].vap_reports[j];

            if (vap_report->sta_traffic_stats != NULL) {
                free(vap_report->sta_traffic_stats);
                vap_report->sta_traffic_stats = NULL;
            }
            if (vap_report->sta_link_metrics != NULL) {
                free(vap_report->sta_link_metrics);
                vap_report->sta_link_metrics = NULL;
            }
        }
    }
}
#endif

static void webconfig_easymesh_free_assoc_maps(webconfig_subdoc_data_t *data)
{
    webconfig_subdoc_decoded_data_t *decoded = &data->u.decoded;
    unsigned int i, j;

    if (data->type != webconfig_subdoc_type_associated_clients) {
        return;
    }

    for (i = 0; i < decoded->num_radios && i < MAX_NUM_RADIOS; i++) {
        rdk_wifi_vap_map_t *vap_map = &decoded->radios[i].vaps;
        for (j = 0; j < vap_map->num_vaps && j < MAX_NUM_VAP_PER_RADIO; j++) {
            rdk_wifi_vap_info_t *vap = &vap_map->rdk_vap_array[j];

            if (vap->associated_devices_map != NULL) {
                hash_map_destroy(vap->associated_devices_map);
                vap->associated_devices_map = NULL;
            }

            if (vap->associated_devices_diff_map != NULL) {
                hash_map_destroy(vap->associated_devices_diff_map);
                vap->associated_devices_diff_map = NULL;
            }
        }
    }
}

/* Free all decoder-allocated memory that webconfig_data_free does not cover.
 * Each individual free function is type-guarded, so this is safe to call
 * unconditionally regardless of subdoc type. Add new per-subdoc free functions
 * here as needed. */
static void webconfig_easymesh_free_decoded(webconfig_subdoc_data_t *data)
{
#ifdef EM_APP
    webconfig_easymesh_free_ap_metrics_report(data);
#endif
    webconfig_easymesh_free_assoc_maps(data);
}

// webconfig_easymesh_decode() will convert the onewifi structures to easymesh structures
webconfig_error_t webconfig_easymesh_decode(webconfig_t *config, const char *str,
        webconfig_external_easymesh_t *data,
        webconfig_subdoc_type_t *type)
{
    webconfig_easymesh_data.u.decoded.external_protos = (webconfig_external_easymesh_t *)data;
    webconfig_easymesh_data.descriptor = webconfig_data_descriptor_translate_to_easymesh;

    if (webconfig_decode(config, &webconfig_easymesh_data, str) != webconfig_error_none) {
        //        *data = NULL;
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Easymesh decode failed\n", __func__, __LINE__);
        webconfig_easymesh_free_decoded(&webconfig_easymesh_data);
        /* note: webconfig_data_free is called internally by webconfig_decode on error */
        return webconfig_error_decode;
    }

    wifi_util_info_print(WIFI_WEBCONFIG,"%s:%d: Easymesh decode subdoc type %d sucessfully\n", __func__, __LINE__, webconfig_easymesh_data.type);
    *type = webconfig_easymesh_data.type;
    //debug_external_protos(&webconfig_easymesh_data, __func__, __LINE__);
    webconfig_easymesh_free_decoded(&webconfig_easymesh_data);
    webconfig_data_free(&webconfig_easymesh_data);
    return webconfig_error_none;
}

// webconfig_easymesh_encode() will convert the easymesh structures to onewifi structures
webconfig_error_t webconfig_easymesh_encode(webconfig_t *config,
        const webconfig_external_easymesh_t *data,
        webconfig_subdoc_type_t type,
        char **str)
{
    wifi_util_info_print(WIFI_WEBCONFIG,"%s:%d: Easymesh encode subdoc type %d\n", __func__, __LINE__, type);

    webconfig_easymesh_data.u.decoded.external_protos = (webconfig_external_easymesh_t *)data;
    webconfig_easymesh_data.descriptor = webconfig_data_descriptor_translate_from_easymesh;
    // debug_external_protos(&webconfig_ovsdb_data, __func__, __LINE__);

    if (webconfig_encode(config, &webconfig_easymesh_data, type) != webconfig_error_none) {
        *str = NULL;
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Easymesh encode failed\n", __func__, __LINE__);
        return webconfig_error_encode;
    }

    if (webconfig_easymesh_raw_data_ptr != NULL) {
        free(webconfig_easymesh_raw_data_ptr);
        webconfig_easymesh_raw_data_ptr = NULL;
    }
    webconfig_easymesh_raw_data_ptr = webconfig_easymesh_data.u.encoded.raw;

    *str = webconfig_easymesh_raw_data_ptr;
    return webconfig_error_none;
}
// sets the default values in em_bss_info_t Easymesh structure
void default_em_bss_info(em_bss_info_t  *vap_row)
{
    vap_row->vap_mode = em_vap_mode_ap;
    vap_row->connect_status = false;
    memset(vap_row->est_svc_params_be,'\0',sizeof(vap_row->est_svc_params_be));
    memset(vap_row->est_svc_params_bk,'\0',sizeof(vap_row->est_svc_params_bk));
    memset(vap_row->est_svc_params_vi,'\0',sizeof(vap_row->est_svc_params_vi));
    memset(vap_row->est_svc_params_vo,'\0',sizeof(vap_row->est_svc_params_vo));

    vap_row->profile_1b_sta_allowed = false;
    vap_row->profile_1b_sta_allowed = false;
    vap_row->r1_disallowed = false;
    vap_row->r1_disallowed = false;
    vap_row->backhaul_use = false;
    vap_row->fronthaul_use = false;
    vap_row->multi_bssid = false;
    vap_row->transmitted_bssid = false;
    vap_row->assoc_allowed_status = 5;

    vap_row->unicast_bytes_sent = 0;
    vap_row->unicast_bytes_rcvd = 0;
    vap_row->numberofsta = 0;
    vap_row->byte_counter_units = 0;

    vap_row->num_fronthaul_akms = 0;

    vap_row->num_backhaul_akms = 0;
}

// sets the default values in em_device_info_t Easymesh structure
void default_em_device_info(em_device_info_t  *device_info, em_ieee_1905_security_info_t *security_info)
{
    snprintf(device_info->id.net_id, sizeof(device_info->id.net_id),"OneWifiMesh");
    snprintf(device_info->multi_ap_cap, sizeof(device_info->multi_ap_cap), "4A==");
    snprintf(device_info->exec_env, sizeof(device_info->exec_env), "testEnv");
    memset(device_info->primary_device_type,'\0',sizeof(device_info->primary_device_type));
    memset(device_info->secondary_device_type,'\0',sizeof(device_info->secondary_device_type));
    device_info->traffic_sep_cap = false;
    device_info->report_unsuccess_assocs = false;
    device_info->traffic_sep_allowed = false;
    device_info->svc_prio_allowed = false;
    device_info->sta_steer_state = false;
    device_info->coord_cac_allowed = false;
    device_info->easy_conn_cap = false;

    device_info->coll_interval = 20000;
    device_info->max_reporting_rate = 1000;
    device_info->ap_metrics_reporting_interval = 200;
    device_info->max_unsuccessful_assoc_report_rate = 100;
    device_info->test_cap = 3;
    device_info->sec_1905.auth_flags = 0;
    device_info->sec_1905.encr_flags = 0;
    device_info->sec_1905.conn_flags = 0;
    device_info->sec_1905.cfg_methods = 0;
    security_info->sec_cap.onboarding_proto = 0;
    security_info->sec_cap.integrity_algo = 0;
    security_info->sec_cap.encryption_algo = 0;

}

static void
populate_device_mlo_capabilities(em_device_info_t *device_info,
    const webconfig_subdoc_decoded_data_t *decoded_params,
    wifi_platform_property_t *wifi_prop)
{
    const rdk_wifi_radio_t *radio;
    wifi_radio_capabilities_t *radio_cap;
    unsigned char mlo_capable_radio_count = 0;
    unsigned char tid_link_mapping_cap = 0;
    unsigned int i, num_radios;
    int radio_index;

    if (device_info == NULL || decoded_params == NULL || wifi_prop == NULL) {
        return;
    }

    num_radios = decoded_params->num_radios;
    if (num_radios > MAX_NUM_RADIOS) {
        num_radios = MAX_NUM_RADIOS;
    }

    for (i = 0; i < num_radios; i++) {
        radio = &decoded_params->radios[i];

        radio_index = convert_radio_name_to_radio_index((char *)radio->name);
        if (radio_index < 0 || (unsigned int)radio_index >= MAX_NUM_RADIOS) {
            continue;
        }

        radio_cap = get_radio_cap_from_radio_index(wifi_prop, (unsigned int)radio_index);
        if (radio_cap == NULL || !radio_cap->wifi7_supported) {
            continue;
        }

        if (radio_cap->mldOperationalCap != 0 && mlo_capable_radio_count < MAX_NUM_MLD_LINKS) {
            mlo_capable_radio_count++;
        }

        if (radio_cap->TIDLinkMapNegotiation) {
            tid_link_mapping_cap = 1;
        }
    }

    device_info->max_nummlds = (mlo_capable_radio_count > 0) ? MLD_UNIT_COUNT : 0;
    device_info->apmld_maxlinks = mlo_capable_radio_count;
    device_info->bstamld_maxlinks = mlo_capable_radio_count;
    device_info->tidlink_map = (unsigned char)(tid_link_mapping_cap & 0x3);
}

// This routine converts DML webconfig subdoc values to em_device_info_t,em_network_info_t easymesh structures
webconfig_error_t   translate_device_object_to_easymesh_for_dml(webconfig_subdoc_data_t *data)
{
    em_device_info_t *device_info = NULL;
    em_network_info_t *network_info = NULL;
    em_ieee_1905_security_info_t *security_info = NULL;

    webconfig_external_easymesh_t *proto = NULL;
    rdk_wifi_radio_t *radio;
    bool dfs_enable = false;
    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    webconfig_subdoc_decoded_data_t *decoded_params;
    decoded_params = &data->u.decoded;
    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (proto->get_device_info(proto->data_model) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_device_info is NULL\n",__func__, __LINE__);
    } else {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_device_info is not NULL\n",__func__, __LINE__);
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Value of get_device_info: %p\n",__func__, __LINE__, (void *)proto->get_device_info(proto->data_model));
    }

    device_info = proto->get_device_info(proto->data_model);
    if (device_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: device_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }
    network_info = proto->get_network_info(proto->data_model);
    if (network_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d:network_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    security_info = proto->get_ieee_1905_security_info(proto->data_model);
    if (security_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d:security_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    snprintf(device_info->software_ver, sizeof(device_info->software_ver), "%s", wifi_prop->software_version);
    snprintf(device_info->manufacturer_model, sizeof(device_info->manufacturer_model), "%s", wifi_prop->manufacturerModel);
    snprintf(device_info->manufacturer, sizeof(device_info->manufacturer), "%s", wifi_prop->manufacturer);
    snprintf(device_info->serial_number, sizeof(device_info->serial_number), "%s", wifi_prop->serialNo);
    //proto->set_num_radio(proto->data_model, wifi_prop->numRadios);
    /* Report the device's regulatory country as Network.Device.{i}.CountryCode.
       Default to US, override only for an in range enum (conversion does not bounds check). */
    snprintf(device_info->country_code, sizeof(device_info->country_code), "US");
    if (decoded_params->num_radios > 0) {
        wifi_countrycode_type_t cc_enum = decoded_params->radios[0].oper.countryCode;
        if ((unsigned int)cc_enum < MAX_WIFI_COUNTRYCODE) {
            country_code_conversion(&cc_enum, device_info->country_code,
                                    sizeof(device_info->country_code), ENUM_TO_STRING);
        }
    }
    for (unsigned int i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        dfs_enable  = radio->oper.DfsEnabled;
        if (dfs_enable)
            break;
    }
    device_info->dfs_enable = dfs_enable;
    default_em_device_info(device_info,security_info);
    populate_device_mlo_capabilities(device_info, decoded_params, wifi_prop);

    // Fill the network_info structure
    memcpy(network_info->ctrl_id.mac, wifi_prop->cm_mac, sizeof(mac_address_t));
    interfacename_from_mac((const mac_address_t *)network_info->ctrl_id.mac,network_info->ctrl_id.name);

    return webconfig_error_none;
}

// This routine converts Radio webconfig subdoc values to em_radio_list_t,em_radio_info_t easymesh structures
webconfig_error_t translate_radio_object_to_easymesh_for_radio(webconfig_subdoc_data_t *data)
{
    em_radio_info_t *em_radio_info;
    em_op_class_info_t *em_op_class_info;
    unsigned int radio_index = 0, per_radio_subdoc = 0, freq_band = 0, radio_count = 0;
    rdk_wifi_radio_t *radio;
    radio_interface_mapping_t *radio_iface_map;
    webconfig_external_easymesh_t *proto;
    wifi_radio_operationParam_t *oper_param;
    webconfig_subdoc_decoded_data_t *decoded_params;
    unsigned int no_of_opclass = 0, i = 0;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: em_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", 
            __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_translate_to_easymesh;
    }
    
    if (data->type == webconfig_subdoc_type_radio_24G) {
        freq_band = WIFI_FREQUENCY_2_4_BAND;
        per_radio_subdoc++;
    } else if (data->type == webconfig_subdoc_type_radio_5G) {
        freq_band = WIFI_FREQUENCY_5_BAND;
        per_radio_subdoc++;
    } else if (data->type == webconfig_subdoc_type_radio_6G) {
        freq_band = WIFI_FREQUENCY_6_BAND;
        per_radio_subdoc++;
    }

    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    for (unsigned int index = 0; index < decoded_params->num_radios; index++) {
        em_radio_info = proto->get_radio_info(proto->data_model, radio_count);
        radio = &decoded_params->radios[index];
        oper_param = &decoded_params->radios[index].oper;
        if ((per_radio_subdoc > 0) && (oper_param->band != freq_band)) {
                continue;
        }
        radio_index = convert_radio_name_to_radio_index(decoded_params->radios[index].name);
        em_radio_info->enabled = oper_param->enable;
        em_radio_info->transmit_power_limit = (int)oper_param->transmitPower;

        if (oper_param->band == WIFI_FREQUENCY_2_4_BAND) {
            em_radio_info->band = em_freq_band_24;
        } else if (oper_param->band == WIFI_FREQUENCY_5_BAND) {
            em_radio_info->band = em_freq_band_5;
        } else if (oper_param->band == WIFI_FREQUENCY_6_BAND) {
            em_radio_info->band = em_freq_band_6;
        }
        
        radio_iface_map = NULL;
        for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }
        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
                __func__, __LINE__, radio_index);
            return webconfig_error_translate_to_easymesh;
        }
        snprintf(em_radio_info->intf.name, sizeof(em_radio_info->intf.name), "%s", radio->name);
        mac_address_from_name(radio_iface_map->interface_name, em_radio_info->intf.mac);
        no_of_opclass = proto->get_num_op_class(proto->data_model);
        radio_count ++;
        for (i = 0; i < oper_param->numOperatingClasses; i++) {
            em_op_class_info = proto->get_op_class_info(proto->data_model, no_of_opclass);
            mac_address_from_name(radio_iface_map->interface_name,em_op_class_info->id.ruid);
            em_op_class_info->id.type = em_op_class_type_capability;
            em_op_class_info->id.op_class = oper_param->operatingClasses[i].opClass;
            em_op_class_info->op_class = oper_param->operatingClasses[i].opClass;
            em_op_class_info->max_tx_power = oper_param->operatingClasses[i].maxTxPower;
            em_op_class_info->num_channels = oper_param->operatingClasses[i].numberOfNonOperChan;
            for (unsigned int k = 0; k < oper_param->operatingClasses[i].numberOfNonOperChan; k++) {
                em_op_class_info->channels[k] = oper_param->operatingClasses[i].nonOperable[k];
            }
            no_of_opclass++;
            proto->set_num_op_class(proto->data_model, no_of_opclass);
        }

        //Update current operating class
        em_op_class_info = proto->get_op_class_info(proto->data_model, no_of_opclass);
        mac_address_from_name(radio_iface_map->interface_name,em_op_class_info->id.ruid);
        em_op_class_info->id.type = em_op_class_type_current;
        em_op_class_info->id.op_class = oper_param->operatingClass;
        em_op_class_info->op_class = oper_param->operatingClass;
        em_op_class_info->channel = oper_param->channel;
        em_op_class_info->tx_power = oper_param->transmitPower;
        no_of_opclass++;
        proto->set_num_op_class(proto->data_model,no_of_opclass);
    }
	proto->set_num_radio(proto->data_model, radio_count);

    return webconfig_error_none;
}

/* Returns true if the given 5 GHz channel number falls in the DFS band
 * (52-64 U-NII-2A, 100-144 U-NII-2C/2E), per IEEE 802.11-2020 Annex E.
 */
static bool is_dfs_channel(unsigned int chan)
{
    return ((chan >= 52 && chan <= 64) || (chan >= 100 && chan <= 144));
}

/* Fill CAC capabilities for one radio. */
static void fill_cac_cap(const wifi_radio_capabilities_t *hal_radio_cap,
    const wifi_radio_operationParam_t *oper_param,
    em_cac_cap_radio_t *cac_cap)
{
    if (oper_param == NULL || hal_radio_cap == NULL) {
        return;
    }
     em_cac_cap_method_t *dst_method = &cac_cap->cac_methods[0];

    dst_method->cac_method = (hal_radio_cap && hal_radio_cap->zeroDFSSupported)
                             ? em_cac_method_continuous_dedicated /* Continuous with Dedicated Radio */
                             : em_cac_method_continuous; /* Continuous CAC */
    dst_method->cac_duration  = 60; /* seconds, regulatory default */
    dst_method->op_classes_num = 0;

    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: filling CAC cap: numOperatingClasses=%u hal_entries=%u DfsEnabled=%d\n",
        __func__, __LINE__, oper_param->numOperatingClasses,
        hal_radio_cap ? hal_radio_cap->num_op_class_entries : 0,
        (int)oper_param->DfsEnabled);

    /* CAC is only applicable to 5 GHz radios (DFS requirement).
     * Confirm the radio has at least one 5 GHz op class (115-130) before
     * proceeding; otherwise skip entirely (e.g. 2.4 GHz or 6 GHz radio). */
    bool is_5ghz_radio = false;
    for (unsigned int i = 0; i < hal_radio_cap->num_op_class_entries && i < MAXNUMOPERCLASSESPERBAND; i++) {
        unsigned int opc = hal_radio_cap->op_class_ch_list[i].op_class;
        if (opc >= 115 && opc <= 130) {
            is_5ghz_radio = true;
            break;
        }
    }
    if (!is_5ghz_radio) {
        wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: no 5 GHz op classes found, skip CAC cap\n",
            __func__, __LINE__);
        return;
    }

    for (unsigned int i = 0; i < hal_radio_cap->num_op_class_entries && i < MAXNUMOPERCLASSESPERBAND; i++) {
        if (dst_method->op_classes_num >= EM_MAX_CAC_OP_CLASS_PER_METHOD) {
            break;
        }

        const op_class_ch_list_t *oc = &hal_radio_cap->op_class_ch_list[i];

        /* 6 GHz has no DFS/CAC requirement - skip entirely. */
        if (oc->op_class >= 131 && oc->op_class <= 137) {
            continue;
        }

        /* Skip op classes that contain no DFS channels. */
        bool has_dfs = false;
        unsigned int ch_limit = (oc->num_channels < MAX_CHANNELS_PER_OP_CLASS)
                                    ? oc->num_channels : MAX_CHANNELS_PER_OP_CLASS;
        for (unsigned int ci = 0; ci < ch_limit; ci++) {
            if (is_dfs_channel((unsigned int)oc->channels[ci])) {
                has_dfs = true;
                break;
            }
        }
        if (!has_dfs) {
            continue;
        }

        /* Find matching operatingClasses[] entry by op_class value to get nonOperable[]. */
        const wifi_operating_classes_t *oper_oc = NULL;
        for (unsigned int j = 0; j < oper_param->numOperatingClasses; j++) {
            if (oper_param->operatingClasses[j].opClass == oc->op_class) {
                oper_oc = &oper_param->operatingClasses[j];
                break;
            }
        }

        /* Enumerate DFS channels minus nonOperable[]. */
        unsigned char cac_chans[EM_MAX_CAC_CHANS_PER_CLASS];
        unsigned char cac_count = 0;
        for (unsigned int ci = 0; ci < ch_limit && cac_count < EM_MAX_CAC_CHANS_PER_CLASS; ci++) {
            if (!is_dfs_channel((unsigned int)oc->channels[ci])) {
                continue; /* only DFS channels */
            }
            bool excluded = false;
            if (oper_oc != NULL) {
                unsigned int non_oper_count = oper_oc->numberOfNonOperChan < MAXNUMNONOPERABLECHANNELS
                                                 ? oper_oc->numberOfNonOperChan : MAXNUMNONOPERABLECHANNELS;
                for (unsigned int ni = 0; ni < non_oper_count; ni++) {
                    if ((unsigned int)oc->channels[ci] == oper_oc->nonOperable[ni]) {
                        excluded = true;
                        break;
                    }
                }
            }
            if (!excluded) {
                cac_chans[cac_count++] = (unsigned char)oc->channels[ci];
            }
        }

        if (cac_count == 0) {
            wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: op_class=%u all CAC channels nonOperable, skip\n",
                __func__, __LINE__, oc->op_class);
            continue;
        }

        wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: op_class=%u added to CAC: %u channels\n",
            __func__, __LINE__, oc->op_class, cac_count);

        em_cac_op_class_t *dst_oc = &dst_method->op_classes[dst_method->op_classes_num];
        dst_oc->op_class = (unsigned char)oc->op_class;
        dst_oc->num      = cac_count;
        memset(dst_oc->channels, 0, sizeof(dst_oc->channels));
        memcpy(dst_oc->channels, cac_chans, cac_count);
        dst_method->op_classes_num++;
    }

    if (dst_method->op_classes_num > 0) {
        cac_cap->cac_methods_num = 1;
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: dst_method->op_classes_num: %d and cac_cap->cac_methods_num: %d\n",
        __func__, __LINE__, dst_method->op_classes_num, cac_cap->cac_methods_num);
}

/*
 * eht_op_params_from_oper() - compute EHT Operation Info fields from
 * wifi_radio_operationParam_t (channel, channelWidth, band).
 *
 * Per IEEE 802.11be:
 *   control : 0=20, 1=40, 2=80, 3=160, 4=320 MHz
 *   ccfs0   : center channel of the primary 80 MHz segment
 *   ccfs1   : center channel of the full wider block (0 for <= 80 MHz)
 *
 * Uses wifi_get_bw*_center_ch() from wifi_util which return channel indices
 * directly (safe to call from both Agent and OneWifi builds).
 */
static void eht_op_params_from_oper(const wifi_radio_operationParam_t *oper,
    unsigned char *out_control, unsigned char *out_ccfs0, unsigned char *out_ccfs1)
{
    if (!out_control || !out_ccfs0 || !out_ccfs1) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Null output parameter(s)\n", __func__, __LINE__);
        return;
    }

    unsigned int ch = oper->channel;
    unsigned char control = 0, ccfs0 = (unsigned char)ch, ccfs1 = 0;

    switch (oper->channelWidth) {
    case WIFI_CHANNELBANDWIDTH_20MHZ:
        control = 0; ccfs0 = (unsigned char)ch; ccfs1 = 0;
        break;

    case WIFI_CHANNELBANDWIDTH_40MHZ: {
        /* Mirrors HAL: secondary_channel = +1 (HT40+) or -1 (HT40-)
         * ccfs0 = ch + secondary_channel * 2
         * cf. update_hostap_iface(): cf1 = freq + secondary_channel*10,
         *     ieee80211_freq_to_chan(cf1) => ch + secondary_channel*2 */
        int sec_offset = (oper->numSecondaryChannels >= 1)
                         ? ((oper->channelSecondary[0] > ch) ? 1 : -1)
                         : 0;
        control = 1;
        ccfs0 = (unsigned char)(ch + sec_offset * 2);
        ccfs1 = 0;
        break;
    }

    case WIFI_CHANNELBANDWIDTH_80MHZ:
        control = 2;
        ccfs0 = wifi_get_bw80_center_ch(ch, oper->band);
        ccfs1 = 0;
        break;

    case WIFI_CHANNELBANDWIDTH_160MHZ:
        control = 3;
        ccfs0 = wifi_get_bw80_center_ch(ch, oper->band);
        ccfs1 = wifi_get_bw160_center_ch(ch, oper->band);
        break;

    case WIFI_CHANNELBANDWIDTH_320MHZ: /* 6 GHz only */
        control = 4;
        ccfs0 = wifi_get_bw160_center_ch(ch, oper->band);
        ccfs1 = wifi_get_bw320_center_ch(ch);
        break;

    default:
        control = 0; ccfs0 = (unsigned char)ch; ccfs1 = 0;
        break;
    }

    *out_control = control;
    *out_ccfs0   = ccfs0;
    *out_ccfs1   = ccfs1;
}

/*
 * fill_eht_ops_from_radio() populate em_eht_operations_bss_t from HAL radio
 * operation parameters and capabilities.
 *
 * Per IEEE 802.11be, the EHT Operation Information Control byte
 * channel-width sub-field encodes:
 *   0 = 20 MHz, 1 = 40 MHz, 2 = 80 MHz, 3 = 160 MHz, 4 = 320 MHz.
 *
 * CCFS0/CCFS1 are derived from oper->channel and oper->channelWidth via
 * eht_op_params_from_oper()
 */
static void fill_eht_ops_from_radio(const wifi_radio_operationParam_t *oper,
    const wifi_radio_capabilities_t *radio_cap,
    em_eht_operations_bss_t *eht_ops_bss)
{
    if (!oper || !eht_ops_bss) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Null parameter(s)\n", __func__, __LINE__);
        return;
    }

    memset(eht_ops_bss, 0, sizeof(*eht_ops_bss));

    bool is_eht = false;
#ifdef CONFIG_IEEE80211BE
    is_eht = ((oper->variant & WIFI_80211_VARIANT_BE) != 0);
#endif /* CONFIG_IEEE80211BE */
    if (!is_eht) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,
            "%s:%d: Radio is not operating in EHT (Wi-Fi 7) mode: wifi7_supported=%d variant=0x%x is_eht=%d\n",
            __func__, __LINE__,
            (radio_cap != NULL) ? (int)radio_cap->wifi7_supported : -1,
            (unsigned int)oper->variant, (int)is_eht);
        return;
    }
    /* Determine whether the radio is operating in EHT (Wi-Fi 7) mode. */

    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s:%d: EHT ops detect: wifi7_supported=%d variant=0x%x is_eht=%d "
        "channel=%u channelWidth=%u\n",
        __func__, __LINE__,
        (radio_cap != NULL) ? (int)radio_cap->wifi7_supported : -1,
        (unsigned int)oper->variant, (int)is_eht,
        oper->channel, (unsigned int)oper->channelWidth);

    eht_ops_bss->op_info_valid          = is_eht ? 1 : 0;
    eht_ops_bss->disabled_subchannel_valid = 0;

    if (radio_cap != NULL) {
        unsigned int copy_len = sizeof(eht_ops_bss->eht_msc_nss_set);
        if (copy_len > EHT_MCS_NSS_CAPAB_LEN) {
            copy_len = EHT_MCS_NSS_CAPAB_LEN;
        }
        memcpy(eht_ops_bss->eht_msc_nss_set, radio_cap->eht_mcs, copy_len);
    }

    /* Control byte, CCFS0 and CCFS1 are derived from channel and channelWidth
     * using the same 802.11be block-centre arithmetic as the HAL. */
    unsigned char d_control = 0, d_ccfs0 = 0, d_ccfs1 = 0;
    eht_op_params_from_oper(oper, &d_control, &d_ccfs0, &d_ccfs1);
    eht_ops_bss->control = d_control;
    eht_ops_bss->ccfs0   = d_ccfs0;
    eht_ops_bss->ccfs1   = d_ccfs1;

    /* --- Puncturing / disabled subchannel bitmap --- */
    if (oper->puncturingInfo.punct_bitmap != 0) {
        eht_ops_bss->disabled_subchannel_valid = 1;
        eht_ops_bss->disabled_subchannel_bitmap[0] =
            (unsigned char)(oper->puncturingInfo.punct_bitmap & 0xFF);
        eht_ops_bss->disabled_subchannel_bitmap[1] =
            (unsigned char)((oper->puncturingInfo.punct_bitmap >> 8) & 0xFF);
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s:%d: EHT ops: op_info_valid=%u control=%u ccfs0=%u ccfs1=%u punct=0x%04x\n",
        __func__, __LINE__,
        eht_ops_bss->op_info_valid, eht_ops_bss->control,
        eht_ops_bss->ccfs0, eht_ops_bss->ccfs1,
        oper->puncturingInfo.punct_bitmap);
}

/* Fill Channel Scan Capability op class list for one radio.
 *
 * Per spec (EasyMesh Channel Scan Capabilities):
 *   Num_Chan = 0  ->  agent can scan ALL channels in the operating class.
 *   Num_Chan > 0  ->  agent can only scan the listed channels.
 *
 * For each op class in oper_param->operatingClasses[], the full E-4 channel
 * list is looked up from hal_radio_cap->op_class_ch_list[] and the nonOperable[]
 * channels are subtracted to produce the explicit scannable channel list.
 * If the op class is absent from the HAL table, num=0 is emitted
 * (spec-safe: implies all channels scannable).
 */
static void fill_scan_cap_op_classes(const wifi_radio_capabilities_t *hal_radio_cap,
    const wifi_radio_operationParam_t *oper_param,
    em_channel_scan_cap_radio_t *ch_scan)
{

    if ((hal_radio_cap == NULL) || (oper_param == NULL) || (ch_scan == NULL)) {
        return;
    }

    ch_scan->op_classes_num = 0;

    for (unsigned int i = 0; i < oper_param->numOperatingClasses &&
         ch_scan->op_classes_num < EM_MAX_OPCLASS; i++) {

        const wifi_operating_classes_t *oper_oc = &oper_param->operatingClasses[i];
        const op_class_ch_list_t *oc = NULL;
        em_scan_cap_op_class_info_t *scan_entry = &ch_scan->op_classes[ch_scan->op_classes_num];

        scan_entry->op_class = (unsigned char)oper_oc->opClass;
        memset(scan_entry->channels.channel, 0, EM_MAX_CHANNELS_IN_LIST);

        /* Look up the full HAL channel list for this operating class. */
        for (unsigned int j = 0; j < hal_radio_cap->num_op_class_entries; j++) {
            if (hal_radio_cap->op_class_ch_list[j].op_class == oper_oc->opClass) {
                oc = &hal_radio_cap->op_class_ch_list[j];
                break;
            }
        }

        if (oc == NULL) {
            /* Op class absent from HAL table: emit num=0 (all channels scannable). */
            scan_entry->num = 0;
            ch_scan->op_classes_num++;
            continue;
        }

        unsigned char count = 0;
        unsigned int ch_limit = (oc->num_channels < MAX_CHANNELS_PER_OP_CLASS)
                                    ? oc->num_channels : MAX_CHANNELS_PER_OP_CLASS;
        unsigned int non_oper_count = oper_oc->numberOfNonOperChan < MAXNUMNONOPERABLECHANNELS
                                         ? oper_oc->numberOfNonOperChan : MAXNUMNONOPERABLECHANNELS;
        for (unsigned int ci = 0; ci < ch_limit && count < EM_MAX_CHANNELS_IN_LIST; ci++) {
            bool excluded = false;
            for (unsigned int ni = 0; ni < non_oper_count; ni++) {
                if ((unsigned int)oc->channels[ci] == oper_oc->nonOperable[ni]) {
                    excluded = true;
                    break;
                }
            }
            if (!excluded) {
                scan_entry->channels.channel[count++] = oc->channels[ci];
            }
        }

        /* Num_Chan = 0 means "all channels scannable" per EasyMesh spec,
         * so skip this op class if filtering left no scannable channels. */
        if (count == 0) {
            continue;
        }
        scan_entry->num = count;

        ch_scan->op_classes_num++;
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: ch_scan->op_classes_num: %d\n",
        __func__, __LINE__, ch_scan->op_classes_num);
}
/* Helper function to translate radio capabilities from OneWifi to EasyMesh */
static webconfig_error_t translate_radio_capability_to_easymesh(wifi_platform_property_t *wifi_prop,
    unsigned int radio_index,
    em_radio_cap_info_t *cap_info,
    const wifi_radio_operationParam_t *oper_param)
{
    wifi_radio_capabilities_t *radio_cap;
    em_ap_ht_cap_t  *em_ht_cap;
    em_ap_vht_cap_t *em_vht_cap;
    em_ap_he_cap_t  *em_he_cap;
    em_radio_wifi6_cap_data_t *wifi6_cap;
    em_wifi7_agent_cap_t *wifi7_cap;
    em_wifi7_mlo_cap_support_tlv_t *wifi7_radio;
    unsigned int i;
    const unsigned char *phy;
    const unsigned char *mac;
    int rx_streams = 0, tx_streams = 0, max_rx_nss = 0, max_tx_nss = 0;
    uint16_t rx_map = 0, tx_map = 0, rx_mcs = 0, tx_mcs = 0;

    if (cap_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: NULL cap_info pointer\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    radio_cap = get_radio_cap_from_radio_index(wifi_prop, radio_index);
    if (radio_cap == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: radio_cap lookup failed for radio_index:%u\n",
            __func__, __LINE__, radio_index);
        return webconfig_error_translate_to_easymesh;
    }
    em_ht_cap = &cap_info->ht_cap;
    em_vht_cap = &cap_info->vht_cap;
    em_he_cap = &cap_info->he_cap;
    wifi6_cap = &cap_info->wifi6_cap;
    wifi7_cap = &cap_info->wifi7_cap;

    memset(em_ht_cap, 0, sizeof(*em_ht_cap));
    memset(em_vht_cap, 0, sizeof(*em_vht_cap));
    memset(em_he_cap, 0, sizeof(*em_he_cap));
    memset(wifi6_cap, 0, sizeof(*wifi6_cap));
    memset(wifi7_cap, 0, sizeof(*wifi7_cap));

    memcpy(em_ht_cap->ruid, cap_info->ruid.mac, sizeof(mac_address_t));
    memcpy(em_vht_cap->ruid, cap_info->ruid.mac, sizeof(mac_address_t));
    memcpy(em_he_cap->ruid, cap_info->ruid.mac, sizeof(mac_address_t));
    cap_info->mode = radio_cap->mode[0];
    // HT capabilities
    em_ht_cap->ht_sprt_40mhz = (radio_cap->ht_capab & (1 << 1)) ? 1 : 0;
    em_ht_cap->gi_sprt_40mhz = (radio_cap->ht_capab & (1 << 6)) ? 1 : 0;
    em_ht_cap->gi_sprt_20mhz = (radio_cap->ht_capab & (1 << 5)) ? 1 : 0;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: HT caps: 40MHz:%d GI40:%d GI20:%d\n",
        __func__, __LINE__,
        em_ht_cap->ht_sprt_40mhz,
        em_ht_cap->gi_sprt_40mhz,
        em_ht_cap->gi_sprt_20mhz);

    for (int i = 0; i < 4; i++) {
        if (radio_cap->mcs_set[i])
            rx_streams = i + 1;
    }
    tx_streams = rx_streams;
    em_ht_cap->max_sprt_rx_streams = rx_streams;
    em_ht_cap->max_sprt_tx_streams = tx_streams;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: HT streams RX:%d TX:%d\n",
        __func__, __LINE__, rx_streams, tx_streams);

    // VHT
    rx_map = radio_cap->vht_mcs_set[0] | (radio_cap->vht_mcs_set[1] << 8);
    tx_map = radio_cap->vht_mcs_set[4] | (radio_cap->vht_mcs_set[5] << 8);
    em_vht_cap->sprt_tx_mcs = tx_map;
    em_vht_cap->sprt_rx_mcs = rx_map;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: VHT MCS rx_map:0x%04x tx_map:0x%04x\n",
        __func__, __LINE__, rx_map, tx_map);

    em_vht_cap->gi_sprt_160mhz = (radio_cap->vht_capab & (1 << 6)) ? 1 : 0;
    em_vht_cap->gi_sprt_80mhz  = (radio_cap->vht_capab & (1 << 5)) ? 1 : 0;

    tx_streams = rx_streams = 0;
    for (int i = 0; i < 8; i++) {
        if (((rx_map >> (i * 2)) & 0x3) != 3)
            rx_streams = i + 1;

        if (((tx_map >> (i * 2)) & 0x3) != 3)
            tx_streams = i + 1;
    }
    em_vht_cap->max_sprt_rx_streams = rx_streams;
    em_vht_cap->max_sprt_tx_streams = tx_streams;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: VHT streams RX:%d TX:%d\n",
        __func__, __LINE__, rx_streams, tx_streams);

    em_vht_cap->mu_beamformer_cap = (radio_cap->vht_capab & (1 << 19)) ? 1 : 0;
    em_vht_cap->su_beamformer_cap = (radio_cap->vht_capab & (1 << 11)) ? 1 : 0;
    em_vht_cap->sprt_160mhz    = (radio_cap->vht_capab & (1 << 2)) ? 1 : 0;
    em_vht_cap->sprt_80_80_mhz = (radio_cap->vht_capab & (1 << 3)) ? 1 : 0;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: VHT BF SU:%d MU:%d 160:%d 80+80:%d\n",
        __func__, __LINE__,
        em_vht_cap->su_beamformer_cap,
        em_vht_cap->mu_beamformer_cap,
        em_vht_cap->sprt_160mhz,
        em_vht_cap->sprt_80_80_mhz);

    // HE
    phy = radio_cap->he_phy_cap;
    mac = radio_cap->he_mac_cap;

    em_he_cap->sprt_160mhz =
        (phy[0] & (1 << HE_PHY_CHAN_WIDTH_160_BIT)) ? 1 : 0;
    em_he_cap->sprt_80_80_mhz =
        (phy[0] & (1 << HE_PHY_CHAN_WIDTH_80P80_BIT)) ? 1 : 0;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: HE BW 160:%d 80+80:%d\n",
        __func__, __LINE__,
        em_he_cap->sprt_160mhz,
        em_he_cap->sprt_80_80_mhz);

    int maps = 1; // 80 MHz always present
    if (em_he_cap->sprt_160mhz) {
        maps++;
    }
    if (em_he_cap->sprt_80_80_mhz) {
        maps++;
    }

    maps = (maps > HE_MAX_MCS_MAPS) ? HE_MAX_MCS_MAPS : maps;
    em_he_cap->sprt_mcs_len = maps * 4;  // each map = 2-bytes for each TX/RX

    for (int i = 0; i < maps; i++) {
        // First 2 bytes → RX
        rx_mcs =
            ((uint16_t)radio_cap->he_mcs_nss_set[i * 4 + 1] << 8) |
            (uint16_t)radio_cap->he_mcs_nss_set[i * 4];

        // Next 2 bytes → TX
        tx_mcs =
            ((uint16_t)radio_cap->he_mcs_nss_set[i * 4 + 3] << 8) |
            (uint16_t)radio_cap->he_mcs_nss_set[i * 4 + 2];

        em_he_cap->sprt_tx_rx_mcs[i].rx_he_mcs = rx_mcs;
        em_he_cap->sprt_tx_rx_mcs[i].tx_he_mcs = tx_mcs;

        wifi_util_dbg_print(WIFI_WEBCONFIG,
            "%s:%d: HE MCS[%d] TX=0x%04x RX=0x%04x\n",
            __func__, __LINE__, i, tx_mcs, rx_mcs);
    }

    // NSS
    //  Index	Bandwidth
    //     0	80 MHz
    //     1	160 MHz
    //     2	80+80 MHz
    // Pick the correct MCS map based on channel width
    em_ap_he_mcs_maps_t selected_map = em_he_cap->sprt_tx_rx_mcs[0];
    if (em_he_cap->sprt_160mhz && maps >= 2)
        selected_map = em_he_cap->sprt_tx_rx_mcs[1];
    if (em_he_cap->sprt_80_80_mhz && maps >= 3)
        selected_map = em_he_cap->sprt_tx_rx_mcs[2];
    // Extract max NSS from selected MCS map
    // TX NSS
    for (int ss = 0; ss < HE_MCS_MAP_MAX_STREAMS; ss++) {
        uint8_t val = (selected_map.tx_he_mcs >>
                    (ss * HE_MCS_MAP_BITS_PER_STREAM)) & 0x3;
        if (val != 3)  // 3 = not supported
            max_tx_nss = ss + 1;
    }

    // RX NSS
    for (int ss = 0; ss < HE_MCS_MAP_MAX_STREAMS; ss++) {
        uint8_t val = (selected_map.rx_he_mcs >>
                    (ss * HE_MCS_MAP_BITS_PER_STREAM)) & 0x3;
        if (val != 3)
            max_rx_nss = ss + 1;
    }
    em_he_cap->max_sprt_tx_streams = max_tx_nss;
    em_he_cap->max_sprt_rx_streams = max_rx_nss;

    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s:%d: HE NSS TX:%d RX:%d\n",
        __func__, __LINE__,
        max_tx_nss, max_rx_nss);

    em_he_cap->su_beamformer_cap =
        (phy[3] & (1 << HE_PHY_SU_BEAMFORMER_BIT)) ? 1 : 0;
    em_he_cap->mu_beamformer_cap =
        (phy[4] & (1 << HE_PHY_MU_BEAMFORMER_BIT)) ? 1 : 0;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: HE BF SU:%d MU:%d\n",
        __func__, __LINE__,
        em_he_cap->su_beamformer_cap,
        em_he_cap->mu_beamformer_cap);

    em_he_cap->ul_ofdma_cap =
        (mac[2] & (1 << HE_MAC_UL_OFDMA_BIT)) ? 1 : 0;
    em_he_cap->dl_ofdma_cap =
        (mac[2] & (1 << HE_MAC_DL_OFDMA_BIT)) ? 1 : 0;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: HE OFDMA UL:%d DL:%d\n",
        __func__, __LINE__,
        em_he_cap->ul_ofdma_cap,
        em_he_cap->dl_ofdma_cap);

    uint8_t max_ul_mumimo_rx = phy[8] & 0x0F;
    em_he_cap->ul_mimo_cap = (max_ul_mumimo_rx > 0) ? 1 : 0;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: HE UL MU-MIMO:%d (raw:%d)\n",
        __func__, __LINE__,
        em_he_cap->ul_mimo_cap,
        max_ul_mumimo_rx);

    em_he_cap->ul_mimo_ofdma_cap =
        (em_he_cap->ul_mimo_cap && em_he_cap->ul_ofdma_cap) ? 1 : 0;
    em_he_cap->dl_mimo_ofdma_cap =
        (em_he_cap->dl_ofdma_cap && em_he_cap->mu_beamformer_cap) ? 1 : 0;
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: HE derived UL_MIMO_OFDMA:%d DL_MIMO_OFDMA:%d\n",
        __func__, __LINE__,
        em_he_cap->ul_mimo_ofdma_cap,
        em_he_cap->dl_mimo_ofdma_cap);

    if (radio_cap->wifi6_supported) {
        mac_addr_str_t mac_str;
        uint8_mac_to_string_mac(cap_info->ruid.mac, mac_str);
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: radio_cap index: %d and mac:%s and radio_index:%d\n", __func__,
            __LINE__, radio_index, mac_str, radio_index);

        //AP role
        wifi6_cap->num_role = 1;
        for (int role = 0; role < wifi6_cap->num_role; role++) {
            wifi6_cap->roles[role].role_head.agent_role = 0; /* AP */

            /* HE PHY: Channel width (byte 0) */
            wifi6_cap->roles[role].role_head.he_160  = (phy[0] & (1u << HE_PHY_CHAN_WIDTH_160_BIT)) ? 1 : 0;
            wifi6_cap->roles[role].role_head.he_8080 = (phy[0] & (1u << HE_PHY_CHAN_WIDTH_80P80_BIT)) ? 1 : 0;

            /* HE PHY: Beamforming (bytes 3, 4, 5, 6) */
            wifi6_cap->roles[role].role_tail.su_beam_former = (phy[3] & (1u << HE_PHY_SU_BEAMFORMER_BIT)) ? 1 : 0;
            wifi6_cap->roles[role].role_tail.su_beam_formee = (phy[4] & (1u << HE_PHY_SU_BEAMFORMEE_BIT)) ? 1 : 0;
            wifi6_cap->roles[role].role_tail.mu_beam_former  = (phy[4] & (1u << HE_PHY_MU_BEAMFORMER_BIT)) ? 1 : 0;
            wifi6_cap->roles[role].role_tail.beam_formee_sts_l80 = (phy[5] & 0x38u) ? 1 : 0;  /* Nr bits 3-5 */
            wifi6_cap->roles[role].role_tail.beam_formee_sts_g80 = (phy[6] & 0x38u) ? 1 : 0;  /* Nr bits 3-5 for >80MHz */

            /* HE PHY byte 8: Number of RX/TX HE-MIMO-LTF (4 bits each) */
            wifi6_cap->roles[role].role_tail.max_ul_mumimo_rx = phy[8] & 0x0Fu;
            wifi6_cap->roles[role].role_tail.max_dl_mumimo_tx = (phy[8] >> 4) & 0x0Fu;

            /* HE MAC: OFDMA (byte 2 in 4-byte mac_cap); UL MU-MIMO inferred from PHY */
            wifi6_cap->roles[role].role_tail.dl_ofdma = (mac[2] & (1u << HE_MAC_DL_OFDMA_BIT)) ? 1 : 0;
            wifi6_cap->roles[role].role_tail.ul_ofdma = (mac[2] & (1u << HE_MAC_UL_OFDMA_BIT)) ? 1 : 0;
            wifi6_cap->roles[role].role_tail.ul_mumimo = (wifi6_cap->roles[role].role_tail.max_ul_mumimo_rx != 0) ? 1 : 0;

            /* HE MAC byte 5 (not in rdk 4-byte mac_cap): max OFDMA RU; use 0 or skip */
            wifi6_cap->roles[role].role_tail.max_dl_ofdma_tx = 0;
            wifi6_cap->roles[role].role_tail.max_ul_ofdma_rx = 0;

            /* HE MAC: TWT (byte 0) */
            wifi6_cap->roles[role].role_tail.twt_req  = (mac[0] & (1u << HE_MAC_TWT_REQ_BIT)) ? 1 : 0;
            wifi6_cap->roles[role].role_tail.twt_resp = (mac[0] & (1u << HE_MAC_TWT_RESP_BIT)) ? 1 : 0;

            wifi6_cap->roles[role].role_tail.anticipated_channel_usage = 0;
            wifi6_cap->roles[role].role_tail.spatial_reuse = 0;
            wifi6_cap->roles[role].role_tail.mu_edca = 0;
            wifi6_cap->roles[role].role_tail.multi_bssid = 0;
            wifi6_cap->roles[role].role_tail.mu_rts = 0;
            wifi6_cap->roles[role].role_tail.rts = 0;

            wifi6_cap->roles[role].role_head.mcs_nss_num = maps * 4;
            for (i = 0; i < MAX_MCS; i++) {
                wifi6_cap->roles[role].sprt_tx_rx_mcs[i].rx_he_mcs = rx_mcs;
                wifi6_cap->roles[role].sprt_tx_rx_mcs[i].tx_he_mcs = tx_mcs;
            }
        }
    }

    if (radio_cap->wifi7_supported) {
        wifi7_radio = &wifi7_cap->mlo_cap_support;
        memset(wifi7_radio, 0, sizeof(*wifi7_radio));
        memcpy(wifi7_radio->ruid, cap_info->ruid.mac, sizeof(mac_address_t));

        unsigned short eht_mac = (unsigned short)radio_cap->eht_mac_cap;
        (void)eht_mac;

        /* Extract WiFi 7 Multi-Link modes from mldOperationalCap */
        wifi_multi_link_modes_t mld_modes = radio_cap->mldOperationalCap;

        /* AP mode support */
        wifi7_radio->ap_str_support    = (mld_modes & STR) ? 1 : 0;
        wifi7_radio->ap_nstr_support   = (mld_modes & NSTR) ? 1 : 0;
        wifi7_radio->ap_emlsr_support  = (mld_modes & eMLSR) ? 1 : 0;
        wifi7_radio->ap_emlmr_support  = (mld_modes & eMLMR) ? 1 : 0;

        /* BSTA (Backhaul STA) mode support */
        wifi7_radio->bsta_str_support    = (mld_modes & STR) ? 1 : 0;
        wifi7_radio->bsta_nstr_support   = (mld_modes & NSTR) ? 1 : 0;
        wifi7_radio->bsta_emlsr_support  = (mld_modes & eMLSR) ? 1 : 0;
        wifi7_radio->bsta_emlmr_support  = (mld_modes & eMLMR) ? 1 : 0;

        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: ap_str_support: %d, ap_nstr_support: %d, ap_emlsr_support: %d, \
            ap_emlmr_support: %d, bsta_str_support: %d, bsta_nstr_support: %d, bsta_emlsr_support: %d, bsta_emlmr_support: %d\n", __func__, \
            __LINE__, wifi7_radio->ap_str_support, wifi7_radio->ap_nstr_support, wifi7_radio->ap_emlsr_support, wifi7_radio->ap_emlmr_support, \
            wifi7_radio->bsta_str_support, wifi7_radio->bsta_nstr_support, wifi7_radio->bsta_emlsr_support, wifi7_radio->bsta_emlmr_support);
    }

    memset(&cap_info->ch_scan, 0, sizeof(cap_info->ch_scan));
    memcpy(cap_info->ch_scan.ruid, cap_info->ruid.mac, sizeof(mac_address_t));
    cap_info->ch_scan.scan_impact = radio_cap->scan_impact;
    cap_info->ch_scan.boot_only = radio_cap->boot_only;
    cap_info->ch_scan.min_scan_interval = radio_cap->min_scan_interval;

    memset(&cap_info->cac_cap, 0, sizeof(em_cac_cap_radio_t));
    memcpy(cap_info->cac_cap.ruid, cap_info->ruid.mac, sizeof(mac_address_t));
    fill_cac_cap(radio_cap, oper_param, &cap_info->cac_cap);

    return webconfig_error_none;
}

// This routine converts DML webconfig subdoc values to em_radio_list_t,em_radio_info_t easymesh structures
webconfig_error_t translate_radio_object_to_easymesh_for_dml(webconfig_subdoc_data_t *data)
{
    em_radio_info_t *em_radio_info;
    em_op_class_info_t *em_op_class_info;
    unsigned int radio_index = 0, bss_count = 0, op_class_count = 0;
    rdk_wifi_radio_t *radio;
    wifi_vap_info_t	*vap;
    wifi_vap_info_map_t *vap_map;
    radio_interface_mapping_t *radio_iface_map;
    webconfig_external_easymesh_t *proto;
    wifi_radio_operationParam_t *oper_param;
    webconfig_subdoc_decoded_data_t *decoded_params;
    mac_addr_str_t mac_str;
    wifi_radio_capabilities_t *hal_radio_cap;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: em_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", 
            __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_translate_to_easymesh;
    }
    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    for (unsigned int index = 0; index < decoded_params->num_radios; index++) {
        em_radio_info = proto->get_radio_info(proto->data_model, index);
        radio = &decoded_params->radios[index];
        em_op_class_info = proto->get_op_class_info(proto->data_model, index);
        bss_count = 0;
        vap_map = &radio->vaps.vap_map;
        for (unsigned int j = 0; j < radio->vaps.num_vaps; j++) {
            vap = &vap_map->vap_array[j];
            if (is_vap_hotspot(wifi_prop,vap->vap_index) == true) {
                continue;
            }
            bss_count++;
        }

        oper_param = &decoded_params->radios[index].oper;
        radio_index = convert_radio_name_to_radio_index(decoded_params->radios[index].name);
        if (radio_index >= MAX_NUM_RADIOS) {
            wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: invalid radio_index %u for radio '%s'\n",
                __func__, __LINE__, radio_index, decoded_params->radios[index].name);
            continue;
        }
        em_radio_info->enabled = oper_param->enable;
        em_radio_info->transmit_power_limit = (int)oper_param->transmitPower;
        //translate frequency band of wifi_freq_bands_t to em_freq_band_t specified in IEEE-1905-1-2013 table 6-23 
        if (oper_param->band == WIFI_FREQUENCY_2_4_BAND) {
            em_radio_info->band = em_freq_band_24;
        } else if (oper_param->band == WIFI_FREQUENCY_5_BAND ||
            oper_param->band == WIFI_FREQUENCY_5L_BAND ||
            oper_param->band == WIFI_FREQUENCY_5H_BAND) {
            em_radio_info->band = em_freq_band_5;
        } else if (oper_param->band == WIFI_FREQUENCY_6_BAND) {
            em_radio_info->band = em_freq_band_6;
        }
        radio_iface_map = NULL;
        for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }
        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
                __func__, __LINE__, radio_index);
            return webconfig_error_translate_to_easymesh;
        }
        snprintf(em_radio_info->intf.name, sizeof(em_radio_info->intf.name), "%s", radio_iface_map->radio_name);
        mac_address_from_name(radio_iface_map->interface_name, em_radio_info->intf.mac);
        op_class_count = proto->get_num_op_class(proto->data_model);
        for (unsigned int j = 0; j < oper_param->numOperatingClasses; j++) {
            em_op_class_info = (em_op_class_info_t *)(proto->get_op_class_info(proto->data_model, op_class_count));
            mac_address_from_name(radio_iface_map->interface_name, em_op_class_info->id.ruid);
            em_op_class_info->id.type = 2;
            em_op_class_info->id.op_class = oper_param->operatingClasses[j].opClass;
            em_op_class_info->op_class = oper_param->operatingClasses[j].opClass;
            em_op_class_info->max_tx_power = oper_param->operatingClasses[j].maxTxPower;
            em_op_class_info->num_channels = oper_param->operatingClasses[j].numberOfNonOperChan;
            for (unsigned int i = 0; i < oper_param->operatingClasses[j].numberOfNonOperChan; i++) {
                em_op_class_info->channels[i] = oper_param->operatingClasses[j].nonOperable[i];
            }
			op_class_count++;
        }
        //Update current operating class
        em_op_class_info = proto->get_op_class_info(proto->data_model, op_class_count);
        mac_address_from_name(radio_iface_map->interface_name,em_op_class_info->id.ruid);
        em_op_class_info->id.type = 1;
        em_op_class_info->op_class = oper_param->operatingClass;
        em_op_class_info->id.op_class = oper_param->operatingClass;
        em_op_class_info->channel = oper_param->channel;
        em_op_class_info->tx_power = oper_param->transmitPower;

        //Incrementing the number of operating classes by one, as the dml lacks an operating class for current.
        proto->set_num_op_class(proto->data_model, (op_class_count+1));
        mac_address_from_name(radio_iface_map->interface_name, em_radio_info->intf.mac);

        //Add default params of radio_info
        em_radio_info->number_of_unassoc_sta = 0;
        em_radio_info->noise = 90;
        em_radio_info->utilization = 50;
        em_radio_info->traffic_sep_combined_fronthaul = 0;
        em_radio_info->traffic_sep_combined_backhaul = 0;
        em_radio_info->steering_policy = 0;
        em_radio_info->channel_util_threshold = 0;
        em_radio_info->rcpi_steering_threshold = 0;
        em_radio_info->sta_reporting_rcpi_threshold = 0;
        em_radio_info->sta_reporting_hysteresis_margin_override = 0;
        em_radio_info->channel_utilization_reporting_threshold = 0;
        em_radio_info->associated_sta_traffic_stats_inclusion_policy = 0;
        em_radio_info->associated_sta_link_mterics_inclusion_policy = 0;
        snprintf(em_radio_info->chip_vendor, sizeof(em_radio_info->chip_vendor), "%s", wifi_prop->manufacturer);

        em_radio_cap_info_t *radio_cap = proto->get_radio_cap(proto->data_model, radio_iface_map->radio_index);
        if (radio_cap == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: radio_cap not found\n", __func__, __LINE__);
            return webconfig_error_translate_to_easymesh;
        }
        memcpy(radio_cap->ruid.mac, em_radio_info->intf.mac, sizeof(mac_address_t));
        uint8_mac_to_string_mac(radio_cap->ruid.mac, mac_str);
        wifi_util_info_print(WIFI_WEBCONFIG, "%s:%d: radio_cap index: %u and mac:%s and radio_index:%u\n", __func__,
            __LINE__, index, mac_str, radio_index);

        if (translate_radio_capability_to_easymesh(wifi_prop, radio_iface_map->radio_index, radio_cap, oper_param) != webconfig_error_none) {
            wifi_util_error_print(WIFI_WEBCONFIG,
                "%s:%d: Failed to translate radio capabilities for radio_index:%u\n",
                __func__, __LINE__, radio_iface_map->radio_index);
            return webconfig_error_translate_to_easymesh;
        }

        // Populate ch_scan.op_classes[] for Channel Scan Capabilities.
        hal_radio_cap = get_radio_cap_from_radio_index(wifi_prop, radio_iface_map->radio_index);
        if (hal_radio_cap != NULL) {
            fill_scan_cap_op_classes(hal_radio_cap, oper_param, &radio_cap->ch_scan);
        } else {
            radio_cap->ch_scan.op_classes_num = 0;
            wifi_util_error_print(WIFI_WEBCONFIG,
                "%s:%d: Missing HAL radio capabilities for radio_index:%u, marking channel scan op classes unavailable\n",
                __func__, __LINE__, radio_iface_map->radio_index);
        }
    }

    return webconfig_error_none;
}

// translate_vap_info_to_em_common() converts common data elements of wifi_vap_info_t to em_bss_info_t of easymesh
webconfig_error_t translate_vap_info_to_em_common(const wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t *vap_row, em_ssid_2_vid_map_info_t  *ssid_vid_map, wifi_platform_property_t *wifi_prop)
{
    unsigned k = 0;
    char mac_str[128] = "";
    radio_interface_mapping_t *radio_iface_map;

    if ((vap_row == NULL) || (vap == NULL)) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: input argument is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_to_easymesh;
    }
    if (vap->vap_mode != wifi_vap_mode_ap) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: vap_mode:%d is not wifi_vap_mode_ap.\n",
            __func__, __LINE__, vap->vap_mode);
        return webconfig_error_translate_to_easymesh;
    }

    vap_row->vap_mode = em_vap_mode_ap;

    vap_row->enabled = vap->u.bss_info.enabled;
    snprintf(vap_row->ssid, sizeof(vap_row->ssid), "%s", vap->u.bss_info.ssid);
    vap_row->vap_index = vap->vap_index;

    // Set the em_bss_info_t vendor_elements to the same as wifi_vap_info_t vendor_elements
    memset(vap_row->vendor_elements, 0, sizeof(vap_row->vendor_elements));
    memcpy(vap_row->vendor_elements, vap->u.bss_info.vendor_elements, vap->u.bss_info.vendor_elements_len);
    vap_row->vendor_elements_len = vap->u.bss_info.vendor_elements_len;


    sprintf(mac_str, "%02x:%02x:%02x:%02x:%02x:%02x", vap->u.bss_info.bssid[0], vap->u.bss_info.bssid[1],
            vap->u.bss_info.bssid[2], vap->u.bss_info.bssid[3],
            vap->u.bss_info.bssid[4], vap->u.bss_info.bssid[5]);
    str_to_mac_bytes(mac_str,vap_row->bssid.mac);
    snprintf(vap_row->bssid.name, sizeof(vap_row->bssid.name), "%s", vap->vap_name);
    convert_vap_name_to_hault_type(&vap_row->id.haul_type, (char *)vap->vap_name);

    default_em_bss_info(vap_row);
    radio_iface_map = NULL;
    for (k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
        if (wifi_prop->radio_interface_map[k].radio_index == vap->radio_index) {
            radio_iface_map = &(wifi_prop->radio_interface_map[k]);
            break;
        }
    }
    if (radio_iface_map == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the interface map entry for %d\n", __func__, __LINE__, vap->vap_index);
        return webconfig_error_translate_to_easymesh;
    }
    snprintf(vap_row->ruid.name, sizeof(vap_row->ruid.name), "%s", radio_iface_map->radio_name);
    mac_address_from_name(radio_iface_map->interface_name, vap_row->ruid.mac);

    return webconfig_error_none;
}

// Fill em_assoc_sta_mld_info_t from assoc_dev_data and VAP info for Wi-Fi 7 MLD-capable clients
static webconfig_error_t fill_assoc_sta_mld_info_from_assoc_dev(
    em_assoc_sta_mld_info_t *sta_mld_info, assoc_dev_data_t *assoc_dev_data, wifi_vap_info_t *vap,
    webconfig_external_easymesh_t *proto)
{
    char ap_mld_mac_str[32] = {};
    char bssid_mac_str[32] = {};

    if (sta_mld_info == NULL || assoc_dev_data == NULL || vap == NULL || proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: input argument is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    memset(sta_mld_info, 0, sizeof(em_assoc_sta_mld_info_t));
    memcpy(sta_mld_info->mac_addr, assoc_dev_data->dev_stats.cli_MACAddress, sizeof(mac_address_t));

    /*
     * EasyMesh Client Association Event (and Affiliated STA Metrics) require a real
     * AP MLD MAC when the client is reported as MLD. WiFi_IsValidMacAddr() only checks
     * string format, so 00:00:00:00:00:00 passes — match fill_ap_mld_info_from_vap and
     * refuse to publish an assoc-STA-MLD row without a non-zero AP MLD MAC. Caller then
     * skips update_assoc_sta_mld_info; Topology Notification uses link BSS encoding.
     */
    static const mac_address_t zero_mac = { 0 };
    uint8_mac_to_string_mac(vap->u.bss_info.bssid, bssid_mac_str);
    uint8_mac_to_string_mac(vap->u.bss_info.mld_info.common_info.mld_addr, ap_mld_mac_str);
    if (!WiFi_IsValidMacAddr(ap_mld_mac_str) ||
        memcmp(vap->u.bss_info.mld_info.common_info.mld_addr, zero_mac,
            sizeof(mac_address_t)) == 0) {
        wifi_util_error_print(WIFI_WEBCONFIG,
            "%s:%d: No usable AP MLD MAC for bssid %s (mld_addr=%s); skip assoc STA MLD update\n",
            __func__, __LINE__, bssid_mac_str, ap_mld_mac_str);
        return webconfig_error_translate_to_easymesh;
    }
    memcpy(sta_mld_info->ap_mld_mac_addr, vap->u.bss_info.mld_info.common_info.mld_addr,
        sizeof(mac_address_t));
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: AP MLD MAC %s for bssid=%s\n", __func__,
        __LINE__, ap_mld_mac_str, bssid_mac_str);

    sta_mld_info->str = (assoc_dev_data->mld_info.cli_MLModeCapa & STR) ? true : false;
    sta_mld_info->nstr = (assoc_dev_data->mld_info.cli_MLModeCapa & NSTR) ? true : false;
    sta_mld_info->emlsr = (assoc_dev_data->mld_info.cli_MLModeCapa & eMLSR) ? true : false;
    sta_mld_info->emlmr = (assoc_dev_data->mld_info.cli_MLModeCapa & eMLMR) ? true : false;

    // One affiliated STA entry per link (one entry per VAP visit)
    sta_mld_info->num_affiliated_sta = 1;
    memcpy(sta_mld_info->affiliated_sta[0].bssid, vap->u.bss_info.bssid, sizeof(mac_address_t));
    memcpy(sta_mld_info->affiliated_sta[0].link_addr, assoc_dev_data->link_address,
        sizeof(mac_address_t));

    return webconfig_error_none;
}

/* em_sta_info_t.frame_body is a fixed array in older unified-wifi-mesh and a pointer to a
 * variable sized body in newer ones. Support both so the build does not depend on merge order. */
static void easymesh_sta_set_frame_body(em_sta_info_t *info, unsigned char *body, unsigned int len)
{
    /* The array is far larger than a pointer, so its size tells the two layouts apart. */
    if (sizeof(info->frame_body) == sizeof(unsigned char *)) {
        /* The pointer only borrows the caller's frame, the receiver copies it. */
        memcpy(&info->frame_body, &body, sizeof(body));
        info->frame_body_len = (body != NULL) ? len : 0;
    } else {
        size_t copy_len = (body != NULL) ? len : 0;

        if (copy_len > sizeof(info->frame_body)) {
            copy_len = sizeof(info->frame_body);
        }
        memset(&info->frame_body, 0, sizeof(info->frame_body));
        if (copy_len > 0) {
            memcpy(&info->frame_body, body, copy_len);
        }
        info->frame_body_len = (unsigned int)copy_len;
    }
}

//Converting data elements of assoc client stats to em_sta_info_t of easymesh
webconfig_error_t translate_associated_clients_to_easymesh_sta_info(webconfig_subdoc_data_t *data)
{
    em_sta_info_t *em_sta_dev_info = NULL;
    unsigned int associated_client_count = 0;
    unsigned int i = 0, j = 0, tag_len = 0, fixed_len = 0, frame_len = 0;
    hash_map_t *sta_map = NULL;
    webconfig_subdoc_decoded_data_t *decoded_params = NULL;
    rdk_wifi_radio_t *radio = NULL;
    wifi_vap_info_map_t *vap_map = NULL;
    wifi_vap_info_t *vap = NULL;
    assoc_dev_data_t *assoc_dev_data = NULL;
    rdk_wifi_vap_info_t *rdk_vap_info = NULL;
    webconfig_external_easymesh_t *proto = NULL;
    struct ieee80211_mgmt *mgmt = NULL;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *) data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (decoded_params->num_radios > MAX_NUM_RADIOS || decoded_params->num_radios < MIN_NUM_RADIOS) {
        wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    //Get the number of radios
    for (i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        vap_map = &radio->vaps.vap_map;
        for (j = 0; j < radio->vaps.num_vaps; j++) {
            //Get the corresponding vap
            vap = &vap_map->vap_array[j];
            if (vap == NULL) {
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the vap entry\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }

            rdk_vap_info = &decoded_params->radios[i].vaps.rdk_vap_array[j];
            if (rdk_vap_info == NULL) {
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: rdk_vap_info NULL\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }

            /* A full document carries its clients in associated_devices_map */
            sta_map = (decoded_params->assoclist_notifier_type == assoclist_notifier_full) ?
                rdk_vap_info->associated_devices_map :
                rdk_vap_info->associated_devices_diff_map;
            if (sta_map != NULL) {
                assoc_dev_data = hash_map_get_first(sta_map);
                while (assoc_dev_data != NULL) {
                    if (associated_client_count >= WEBCONFIG_MAX_ASSOCIATED_CLIENTS) {
                        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Exceeded max number of associated clients %d, vap_name '%s'\n", __func__, __LINE__, WEBCONFIG_MAX_ASSOCIATED_CLIENTS, rdk_vap_info->vap_name);
                        break;
                    }

                    em_sta_dev_info = (em_sta_info_t *)malloc(sizeof(em_sta_info_t));
                    if (em_sta_dev_info == NULL) {
                        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: sta_info malloc failed\n", __func__, __LINE__);
                        return webconfig_error_translate_to_easymesh;
                    }

                    memset(em_sta_dev_info, 0, sizeof(em_sta_info_t));

                    em_radio_info_t *radio_info = proto->get_radio_info(proto->data_model, vap->radio_index);
                    proto->set_num_radio(proto->data_model, decoded_params->num_radios);
                    proto->set_num_bss(proto->data_model, radio->vaps.num_vaps);
                    printf("%s:%d: client_state: %d\n", __func__, __LINE__, assoc_dev_data->client_state);

                    memcpy(em_sta_dev_info->id, assoc_dev_data->dev_stats.cli_MACAddress, sizeof(mac_address_t));
                    if (vap->vap_mode == wifi_vap_mode_ap) {
                        memcpy(em_sta_dev_info->bssid, vap->u.bss_info.bssid,
                            sizeof(mac_address_t));
                    } else if (vap->vap_mode == wifi_vap_mode_sta) {
                        memcpy(em_sta_dev_info->bssid, vap->u.sta_info.bssid,
                            sizeof(mac_address_t));
                    }
                    memcpy(em_sta_dev_info->radiomac, radio_info->intf.mac, sizeof(mac_address_t));
                    em_sta_dev_info->last_ul_rate = assoc_dev_data->dev_stats.cli_LastDataUplinkRate;
                    em_sta_dev_info->last_dl_rate = assoc_dev_data->dev_stats.cli_LastDataDownlinkRate;
                    em_sta_dev_info->retrans_count = assoc_dev_data->dev_stats.cli_RetransCount;
                    em_sta_dev_info->signal_strength=assoc_dev_data->dev_stats.cli_SignalStrength;
                    em_sta_dev_info->pkts_tx=assoc_dev_data->dev_stats.cli_PacketsSent;
                    em_sta_dev_info->pkts_rx=assoc_dev_data->dev_stats.cli_PacketsReceived;
                    em_sta_dev_info->bytes_tx=assoc_dev_data->dev_stats.cli_BytesSent;
                    em_sta_dev_info->bytes_rx=assoc_dev_data->dev_stats.cli_BytesReceived;
                    em_sta_dev_info->errors_tx=assoc_dev_data->dev_stats.cli_ErrorsSent;

                    if (assoc_dev_data->sta_data.msg_data.data == NULL) {
                        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Association frame data not present\n", __func__, __LINE__);
                        free(em_sta_dev_info);
                        return webconfig_error_translate_to_easymesh;
                    }
                    mgmt = (struct ieee80211_mgmt *) assoc_dev_data->sta_data.msg_data.data;
                    /* Store the full 802.11 association request frame body:
                     * fixed fields (capab_info 2B + listen_interval 2B) followed by IEs. */
                    fixed_len = (unsigned int)sizeof(mgmt->u.assoc_req);
                    frame_len = (unsigned int)assoc_dev_data->sta_data.msg_data.frame.len;
                    if (frame_len == 0) {
                        /* Removal records, and some connect records, carry no FrameData. Still
                         * forward the client state, with the empty frame body the receiver
                         * expects (NULL body, zero length). */
                        easymesh_sta_set_frame_body(em_sta_dev_info, NULL, 0);
                    } else if ((frame_len < IEEE80211_HDRLEN + fixed_len) || (frame_len > MAX_FRAME_SZ)) {
                        wifi_util_error_print(WIFI_WEBCONFIG,
                            "%s:%d: Invalid association frame length %u, skipping client\n",
                            __func__, __LINE__, frame_len);
                        free(em_sta_dev_info);
                        assoc_dev_data = hash_map_get_next(sta_map, assoc_dev_data);
                        continue;
                    } else {
                        tag_len = frame_len - IEEE80211_HDRLEN - fixed_len;
                        if (fixed_len + tag_len > EM_MAX_FRAME_BODY_LEN) {
                            tag_len = EM_MAX_FRAME_BODY_LEN - fixed_len;
                        }
                        /* put_sta_info() copies the frame into the data model, so the stored
                         * frame is only borrowed here and nothing needs to be freed. */
                        easymesh_sta_set_frame_body(em_sta_dev_info,
                            (unsigned char *)&mgmt->u.assoc_req, fixed_len + tag_len);
                    }

                    if (assoc_dev_data->client_state == 0) {
                        em_sta_dev_info->associated = true;
                        proto->put_sta_info(proto->data_model, em_sta_dev_info, em_target_sta_map_assoc);
                    } else {
                        em_sta_dev_info->associated = false;
                        proto->put_sta_info(proto->data_model, em_sta_dev_info, em_target_sta_map_disassoc);
                    }
                    free(em_sta_dev_info);

                    // Update assoc STA MLD for Wi-Fi 7 MLD-capable clients on AP mode VAPs
                    if (assoc_dev_data->client_state == 0 &&
                        assoc_dev_data->dev_stats.cli_MLDEnable == true &&
                        vap->vap_mode == wifi_vap_mode_ap) {
                        em_assoc_sta_mld_info_t assoc_sta_mld_info;
                        webconfig_error_t mld_ret = fill_assoc_sta_mld_info_from_assoc_dev(
                            &assoc_sta_mld_info, assoc_dev_data, vap, proto);
                        if (mld_ret == webconfig_error_none) {
                            proto->update_assoc_sta_mld_info(proto->data_model,
                                &assoc_sta_mld_info);
                            wifi_util_dbg_print(WIFI_WEBCONFIG,
                                "%s:%d: Assoc STA MLD info updated for client on vap '%s'\n\n",
                                __func__, __LINE__, rdk_vap_info->vap_name);
                        }
                    }
                    associated_client_count++;
                    assoc_dev_data = hash_map_get_next(sta_map, assoc_dev_data);
                }
            }
        }
    }

    return webconfig_error_none ;
}

//Converting data elements of assoc dev stats to em_sta_info_t of easymesh
webconfig_error_t translate_sta_object_to_easymesh_for_assocdev_stats(webconfig_subdoc_data_t *data)
{
    time_t response_time;
    struct tm *local_time;
    char time_str[32] = {0};
    int sta_size = 0;
    em_sta_info_t *em_sta_dev_info;
    webconfig_external_easymesh_t *proto;
    em_radio_info_t *radio_info;
    em_bss_info_t *bss_info;
    wifi_provider_response_t **assoc_device_stats;
    wifi_associated_dev3_t *client_stats;
    int vap_index = 0, radio_index = 0;
    wifi_platform_property_t *wifi_prop;

    webconfig_subdoc_decoded_data_t *params = &data->u.decoded;
    if (params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_decode;
    }

    assoc_device_stats = (wifi_provider_response_t **)&params->collect_stats.stats;
    sta_size = (*assoc_device_stats)->stat_array_size;

    client_stats = (wifi_associated_dev3_t*)(*assoc_device_stats)->stat_pointer;
    if (client_stats == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d Dev Stats is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    vap_index = (*assoc_device_stats)->args.vap_index;
    wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    radio_index = get_radio_index_for_vap_index(wifi_prop, vap_index);

    response_time = (*assoc_device_stats)->response_time;
    local_time = localtime(&response_time);
    if (local_time != NULL) {
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", local_time);
        //add to timestamp of em_sta_info
    }

    proto = (webconfig_external_easymesh_t *)params->external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: em_sta_info_t is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    for (int count = 0; count < sta_size; count++) {
        radio_info = proto->get_radio_info(proto->data_model, radio_index);
        bss_info = proto->get_bss_info(proto->data_model, vap_index);
        em_sta_dev_info = proto->get_sta_info(proto->data_model, client_stats[count].cli_MACAddress, \
             bss_info->bssid.mac, radio_info->intf.mac, em_target_sta_map_consolidated);
        if (em_sta_dev_info != NULL) {     
            memcpy(em_sta_dev_info->id, client_stats[count].cli_MACAddress, sizeof(mac_address_t));
            memcpy(em_sta_dev_info->timestamp, time_str, sizeof(time_str));
            em_sta_dev_info->last_ul_rate             = client_stats[count].cli_LastDataUplinkRate;
            em_sta_dev_info->last_dl_rate             = client_stats[count].cli_LastDataDownlinkRate;
            //TODO: formulae derivation pending
            em_sta_dev_info->est_ul_rate              = client_stats[count].cli_LastDataUplinkRate;
            em_sta_dev_info->est_dl_rate              = client_stats[count].cli_LastDataDownlinkRate;
            em_sta_dev_info->retrans_count            = client_stats[count].cli_RetransCount;
            //TODO: formulae derivation pending
            em_sta_dev_info->rcpi                     = 0;
            em_sta_dev_info->signal_strength          = client_stats[count].cli_SignalStrength;
            //TODO: formulae derivation pending
            em_sta_dev_info->util_tx                  = client_stats[count].cli_BytesSent;
            //TODO: formulae derivation pending
            em_sta_dev_info->util_rx                  = client_stats[count].cli_BytesReceived;
            em_sta_dev_info->pkts_tx                  = client_stats[count].cli_PacketsSent;
            em_sta_dev_info->pkts_rx                  = client_stats[count].cli_PacketsReceived;
            em_sta_dev_info->bytes_tx                 = client_stats[count].cli_BytesSent;
            em_sta_dev_info->bytes_rx                 = client_stats[count].cli_BytesReceived;
            em_sta_dev_info->errors_tx                = client_stats[count].cli_ErrorsSent;
        }
    }
    return webconfig_error_none;
}

#ifdef EM_APP
webconfig_error_t translate_sta_link_metrics_object_to_easy_mesh_sta_info(webconfig_subdoc_data_t *data)
{
    int sta_size = 0;
    em_sta_info_t *em_sta_dev_info;
    webconfig_external_easymesh_t *proto;
    em_radio_info_t *radio_info;
    em_bss_info_t *bss_info;
    per_sta_metrics_t sta_stats;
    int vap_index = 0, radio_index = 0;
    wifi_platform_property_t *wifi_prop;

    webconfig_subdoc_decoded_data_t *params = &data->u.decoded;
    if (params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_decode;
    }

    sta_size = params->em_sta_link_metrics_rsp.sta_count;

    if (sta_size == 0) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d Dev Stats is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    vap_index = params->em_sta_link_metrics_rsp.vap_index;
    wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    radio_index = get_radio_index_for_vap_index(wifi_prop, vap_index);

    proto = (webconfig_external_easymesh_t *)params->external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: em_sta_info_t is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    for (int count = 0; count < sta_size; count++) {
        sta_stats = params->em_sta_link_metrics_rsp.per_sta_metrics[count];
        radio_info = proto->get_radio_info(proto->data_model, radio_index);
        bss_info = proto->get_bss_info(proto->data_model, vap_index);
        em_sta_dev_info = proto->get_sta_info(proto->data_model, sta_stats.sta_mac, \
            bss_info->bssid.mac, radio_info->intf.mac, em_target_sta_map_consolidated);

        em_radio_info_t *radio_info = proto->get_radio_info(proto->data_model, radio_index);
        em_bss_info_t *bss_info = proto->get_bss_info(proto->data_model, vap_index);

        if (em_sta_dev_info != NULL) {
            memcpy(em_sta_dev_info->id, sta_stats.sta_mac, sizeof(mac_address_t));
            memcpy(em_sta_dev_info->bssid, bss_info->bssid.mac, sizeof(mac_address_t));
            memcpy(em_sta_dev_info->radiomac, radio_info->intf.mac, sizeof(mac_address_t));

            snprintf(em_sta_dev_info->sta_client_type, sizeof(em_sta_dev_info->sta_client_type), "%s", sta_stats.client_type);

            em_sta_dev_info->last_ul_rate             = sta_stats.assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].last_data_uplink_rate;
            em_sta_dev_info->last_dl_rate             = sta_stats.assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].last_data_downlink_rate;

            em_sta_dev_info->est_ul_rate              = sta_stats.assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].est_mac_rate_up;
            em_sta_dev_info->est_dl_rate              = sta_stats.assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].est_mac_rate_down;

            em_sta_dev_info->rcpi                     = sta_stats.assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].rcpi;

            em_sta_dev_info->util_tx                  = sta_stats.assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].utilization_transmit;
            em_sta_dev_info->util_rx                  = sta_stats.assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].utilization_receive;   

            // Update the consolidated map and also put into assoc map to identify which entries are new
            proto->put_sta_info(proto->data_model, em_sta_dev_info, em_target_sta_map_assoc);
        }
    }
    return webconfig_error_none;
}

webconfig_error_t translate_ap_metrics_report_to_easy_mesh_bss_info(webconfig_subdoc_data_t *data)
{
    em_bss_info_t *em_bss_info;
    wifi_vap_info_map_t *vap_map;
    webconfig_subdoc_decoded_data_t *decoded_params;
    wifi_vap_info_t *vap;
    unsigned int j = 0, radio_index = 0;
    rdk_wifi_radio_t *radio;
    webconfig_external_easymesh_t *proto;
    em_ap_metrics_report_t *em_ap_report = NULL;
    em_vap_metrics_t *ap_metrics = NULL;
    em_radio_info_t *radio_info = NULL;
    em_sta_info_t *em_sta_dev_info = NULL;
    radio_metrics_t *radio_metrics = NULL;
    uint32_t v;

    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: translate_ap_metrics_report_to_easy_mesh_bss_info enter\n", __func__, __LINE__);
    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_translate_to_easymesh;
    }

    em_ap_report = &decoded_params->em_ap_metrics_report;

    for (int i = 0; i < em_ap_report->radio_count; i++) {
        radio_index = decoded_params->em_ap_metrics_report.radio_reports[i].radio_index;
        radio_metrics = &decoded_params->em_ap_metrics_report.radio_reports[i].radio_metrics;

        radio = &decoded_params->radios[radio_index];
        vap_map = &radio->vaps.vap_map;

        radio_info = proto->get_radio_info(proto->data_model, radio_index);
        if (radio_info) {
            radio_info->noise =  radio_metrics->noise;
            radio_info->transmit =  radio_metrics->transmit;
            radio_info->receive_self =  radio_metrics->receive_self;
            radio_info->receive_other =  radio_metrics->receive_other;
        }

        for (j = 0; j < radio->vaps.num_vaps; j++) {
            //Get the corresponding vap
            vap = &vap_map->vap_array[j];
            if ((vap->vap_mode != wifi_vap_mode_ap) ) {
                continue;
            }

            int found = 0;
            for (int k = 0; k < MAX_NUM_VAP_PER_RADIO; k++) {
                ap_metrics = &em_ap_report->radio_reports[i].vap_reports[k];
                if (memcmp(ap_metrics->vap_metrics.bssid, vap->u.bss_info.bssid, sizeof(bssid_t)) == 0) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d vap cannot found\n", __func__, __LINE__);
                continue;
            }

            em_bss_info =  (em_bss_info_t *)(proto->get_bss_info_with_mac(proto->data_model, vap->u.bss_info.bssid));
            if (em_bss_info == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Cannot find bss info for index %d\n", __func__, __LINE__, vap->vap_index);
                continue;
            }
            em_bss_info->numberofsta = ap_metrics->sta_cnt;
            em_bss_info->channel_util = ap_metrics->vap_metrics.channel_util;

            em_bss_info->unicast_bytes_sent = ap_metrics->vap_metrics.unicast_bytes_sent;
            em_bss_info->unicast_bytes_rcvd = ap_metrics->vap_metrics.unicast_bytes_rcvd;
            em_bss_info->multicast_bytes_sent = ap_metrics->vap_metrics.multicast_bytes_sent;
            em_bss_info->multicast_bytes_rcvd = ap_metrics->vap_metrics.multicast_bytes_rcvd;
            em_bss_info->broadcast_bytes_sent = ap_metrics->vap_metrics.broadcast_bytes_sent;
            em_bss_info->broadcast_bytes_rcvd = ap_metrics->vap_metrics.broadcast_bytes_rcvd;

            em_bss_info->inc_esp_ac_be = ap_metrics->vap_metrics.inc_esp_ac_be;
            em_bss_info->inc_esp_ac_bk = ap_metrics->vap_metrics.inc_esp_ac_bk;
            em_bss_info->inc_esp_ac_vo = ap_metrics->vap_metrics.inc_esp_ac_vo;
            em_bss_info->inc_esp_ac_vi = ap_metrics->vap_metrics.inc_esp_ac_vi;

            if(em_bss_info->inc_esp_ac_be) {
                v = (uint32_t)ap_metrics->vap_metrics.esp_ac_be;
                em_bss_info->est_svc_params_be[0] = (v >> 16) & 0xFF;
                em_bss_info->est_svc_params_be[1] = (v >> 8)  & 0xFF;
                em_bss_info->est_svc_params_be[2] =  v        & 0xFF;
            }
            if (em_bss_info->inc_esp_ac_bk) {
                v = (uint32_t)ap_metrics->vap_metrics.esp_ac_bk;
                em_bss_info->est_svc_params_bk[0] = (v >> 16) & 0xFF;
                em_bss_info->est_svc_params_bk[1] = (v >> 8)  & 0xFF;
                em_bss_info->est_svc_params_bk[2] =  v        & 0xFF;
            }

            if (em_bss_info->inc_esp_ac_vo) {
                v = (uint32_t)ap_metrics->vap_metrics.esp_ac_vo;
                em_bss_info->est_svc_params_vo[0] = (v >> 16) & 0xFF;
                em_bss_info->est_svc_params_vo[1] = (v >> 8)  & 0xFF;
                em_bss_info->est_svc_params_vo[2] =  v        & 0xFF;
            }

            if (em_bss_info->inc_esp_ac_vi) {
                v = (uint32_t)ap_metrics->vap_metrics.esp_ac_vi;
                em_bss_info->est_svc_params_vi[0] = (v >> 16) & 0xFF;
                em_bss_info->est_svc_params_vi[1] = (v >> 8)  & 0xFF;
                em_bss_info->est_svc_params_vi[2] =  v        & 0xFF;
            }

            if (radio_info == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Cannot find radio info for index %d\n", __func__, __LINE__, radio_index);
                continue;
            }

            per_sta_metrics_t *sta_stats = NULL;
            for (unsigned int count = 0; count < em_bss_info->numberofsta; count++) {
                //wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Assoc Sta count %d\n", __func__, __LINE__, em_bss_info->numberofsta);
                sta_stats = &ap_metrics->sta_link_metrics[count];
                if (sta_stats == NULL) {
                    continue;
                }
                em_sta_dev_info = proto->get_sta_info(proto->data_model, sta_stats->sta_mac, \
                    em_bss_info->bssid.mac, radio_info->intf.mac, em_target_sta_map_consolidated);
                // Update the consolidated map
                // Link metrics and Extended Link metrics
                if (em_sta_dev_info != NULL) {
                    if (ap_metrics->is_sta_link_metrics_enabled == true) {
                        snprintf(em_sta_dev_info->sta_client_type, sizeof(em_sta_dev_info->sta_client_type), "%s", sta_stats->client_type);
                        em_sta_dev_info->last_ul_rate             = sta_stats->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].last_data_uplink_rate;
                        em_sta_dev_info->last_dl_rate             = sta_stats->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].last_data_downlink_rate;
                        em_sta_dev_info->delta_ms                 = sta_stats->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].time_delta;
                        em_sta_dev_info->est_ul_rate              = sta_stats->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].est_mac_rate_up;
                        em_sta_dev_info->est_dl_rate              = sta_stats->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].est_mac_rate_down;
                        em_sta_dev_info->rcpi                     = sta_stats->assoc_sta_link_metrics.assoc_sta_link_metrics_data[0].rcpi;
                        em_sta_dev_info->util_tx                  = sta_stats->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].utilization_transmit;
                        em_sta_dev_info->util_rx                  = sta_stats->assoc_sta_ext_link_metrics.assoc_sta_ext_link_metrics_data[0].utilization_receive;
                    }

                    if (ap_metrics->is_sta_traffic_stats_enabled == true) {
                        //Traffic stats
                        em_sta_dev_info->pkts_tx                  = ap_metrics->sta_traffic_stats[count].packets_sent;
                        em_sta_dev_info->pkts_rx                  = ap_metrics->sta_traffic_stats[count].packets_rcvd;
                        em_sta_dev_info->bytes_tx                 = ap_metrics->sta_traffic_stats[count].bytes_sent;
                        em_sta_dev_info->bytes_rx                 = ap_metrics->sta_traffic_stats[count].bytes_rcvd;
                        em_sta_dev_info->errors_tx                = ap_metrics->sta_traffic_stats[count].tx_packtes_errs;
                        em_sta_dev_info->errors_rx                = ap_metrics->sta_traffic_stats[count].rx_packtes_errs;
                        em_sta_dev_info->retrans_count            = ap_metrics->sta_traffic_stats[count].retrans_cnt;
                    }
                }
            }
        }
    }

    return webconfig_error_none;
}
#endif

// translate_sta_info_to_em_common() converts common data elements of wifi_vap_info_t related to sta to em_bss_info_t of  easymesh
webconfig_error_t translate_sta_info_to_em_common(const wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t *vap_row, em_ssid_2_vid_map_info_t  *ssid_vid_map, wifi_platform_property_t *wifi_prop)
{
    wifi_security_modes_t enum_sec;
    int len = 0;
    unsigned k = 0;
    radio_interface_mapping_t *radio_iface_map = NULL;
    mac_addr_str_t mac_str;

    if ((vap_row == NULL) || (vap == NULL)) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: input argument is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }
    default_em_bss_info(vap_row);

    vap_row->vap_mode = em_vap_mode_sta;

    vap_row->enabled = vap->u.sta_info.enabled;
    vap_row->vap_index = vap->vap_index;
    wifi_util_info_print(WIFI_WEBCONFIG, "%s:%d: vap_index %d vap_name %s\n", __func__, __LINE__, vap->vap_index, vap->vap_name);

    // Copy basic info
    snprintf(vap_row->ssid, sizeof(vap_row->ssid), "%s", vap->u.sta_info.ssid);
    memcpy(vap_row->bssid.mac, vap->u.sta_info.bssid, sizeof(mac_address_t));
    snprintf(vap_row->bssid.name, sizeof(vap_row->bssid.name), "%s", vap->vap_name);
    memcpy(vap_row->sta_mac, vap->u.sta_info.mac, sizeof(mac_address_t));
    uint8_mac_to_string_mac( vap_row->sta_mac, mac_str);
    wifi_util_info_print(WIFI_WEBCONFIG, "Backhaul sta mac: %s\n", mac_str);
    convert_vap_name_to_hault_type(&vap_row->id.haul_type, (char *)vap->vap_name);

    // Copy security info (mode/AKMs)
    enum_sec = vap->u.sta_info.security.mode;
    

    if ((key_mgmt_conversion(&enum_sec, &len, ENUM_TO_STRING, 0, (char(*)[])vap_row->fronthaul_akm, NULL)) != RETURN_OK) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d failed to convert key mgmt: "
                "security mode 0x%x\n", __func__, __LINE__, vap->u.sta_info.security.mode);
        return webconfig_error_translate_to_easymesh;
    }
    vap_row->num_fronthaul_akms = len;
    // Set backhaul AKMs to empty
    vap_row->num_backhaul_akms = 0;
    for (int i=0;i<EM_MAX_AKMS ; i++){
        vap_row->backhaul_akm[i][0] = '\0';
    }

    
    //Copy Passphrase
    snprintf(vap_row->mesh_sta_passphrase, sizeof(vap_row->mesh_sta_passphrase), "%s", vap->u.sta_info.security.u.key.key);
    
    // Find the radio interface map
    for (k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
        if (wifi_prop->radio_interface_map[k].radio_index == vap->radio_index) {
            radio_iface_map = &(wifi_prop->radio_interface_map[k]);
            break;
        }
    }
    if (radio_iface_map == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the interface map entry for %d\n", __func__, __LINE__, vap->vap_index);
        return webconfig_error_translate_to_easymesh;
    }

    // Copy radio information
    snprintf(vap_row->ruid.name, sizeof(vap_row->ruid.name), "%s", radio_iface_map->radio_name);
    mac_address_from_name(radio_iface_map->interface_name, vap_row->ruid.mac);

    if (vap->u.sta_info.conn_status == wifi_connection_status_connected) {
        vap_row->connect_status = true;
    } else {
        vap_row->connect_status = false;
    }
    vap_row->vap_mode = vap->vap_mode;

    return webconfig_error_none;
}

// translate_private_vap_info_to_em_bss_config() converts private data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_private_vap_info_to_em_bss_config(wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t      *vap_row,em_ssid_2_vid_map_info_t  *ssid_vid_map,  wifi_platform_property_t *wifi_prop)
{
    wifi_security_modes_t enum_sec;
    int len = 0;

    if (translate_vap_info_to_em_common(vap, iface_map, vap_row, ssid_vid_map, wifi_prop) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    vap_row->fronthaul_use = true;

    // convert akm to its equivalent string
    enum_sec = vap->u.bss_info.security.mode;
    if ((key_mgmt_conversion(&enum_sec, &len, ENUM_TO_STRING, 0, (char(*)[])vap_row->fronthaul_akm, NULL)) != RETURN_OK) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d failed to convert key mgmt: "
                "security mode 0x%x\n", __func__, __LINE__, vap->u.bss_info.security.mode);
        return webconfig_error_translate_to_easymesh;
    }
    vap_row->num_fronthaul_akms = len;

    return webconfig_error_none;
}

// translate_xhs_vap_info_to_em_bss_config() converts xhs data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_xhs_vap_info_to_em_bss_config(wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t      *vap_row, em_ssid_2_vid_map_info_t  *ssid_vid_map,  wifi_platform_property_t *wifi_prop)
{

    if (translate_vap_info_to_em_common(vap, iface_map, vap_row, ssid_vid_map, wifi_prop) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    /* vap_row->xhs_use = true;

    // convert akm to its equivalent string
    enum_sec = vap->u.bss_info.security.mode;
    if ((key_mgmt_conversion(&enum_sec, &len, ENUM_TO_STRING, 0, (char(*)[])vap_row->xhs_akm)) != RETURN_OK) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d failed to convert key mgmt: "
                "security mode 0x%x\n", __func__, __LINE__, vap->u.bss_info.security.mode);
        return webconfig_error_translate_to_easymesh;
    }
    vap_row->num_xhs_akms = len;
    snprintf(vap_row->xhs_passphrase, sizeof(vap_row->xhs_passphrase), "%s", vap->u.bss_info.security.u.key.key);
     */
    return webconfig_error_none;

}

// translate_lnf_psk_vap_info_to_em_bss_config() converts lnf_psk data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_lnf_psk_vap_info_to_em_bss_config(wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t      *vap_row, em_ssid_2_vid_map_info_t  *ssid_vid_map, wifi_platform_property_t *wifi_prop)
{

    if (translate_vap_info_to_em_common(vap, iface_map, vap_row,ssid_vid_map, wifi_prop) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }
    /* vap_row->lnfpsk_use = true;

    // convert akm to its equivalent string
    enum_sec = vap->u.bss_info.security.mode;
    if ((key_mgmt_conversion(&enum_sec, &len, ENUM_TO_STRING, 0, (char(*)[])vap_row->lnf_psk_akm)) != RETURN_OK) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d failed to convert key mgmt: "
                "security mode 0x%x\n", __func__, __LINE__, vap->u.bss_info.security.mode);
        return webconfig_error_translate_to_easymesh;
    }
    vap_row->num_lnf_psk_akms = len;
    snprintf(vap_row->lnf_psk_passphrase, sizeof(vap_row->lnf_psk_passphrase), "%s", vap->u.bss_info.security.u.key.key);
     */
    return webconfig_error_none;
}

// translate_lnf_radius_vap_info_to_em_bss_config() converts lnf_radio data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_lnf_radius_vap_info_to_em_bss_config(wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t      *vap_row, em_ssid_2_vid_map_info_t  *ssid_vid_map, wifi_platform_property_t *wifi_prop)
{

    if (translate_vap_info_to_em_common(vap, iface_map, vap_row, ssid_vid_map,wifi_prop) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }
    /* vap_row->lnfradius_use = true;

       enum_sec = vap->u.bss_info.security.mode;
       if ((key_mgmt_conversion(&enum_sec, &len, ENUM_TO_STRING, 0, (char(*)[])vap_row->lnf_radius_akm)) != RETURN_OK) {
            wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d failed top convert key mgmt: "
                    "security mode 0x%x\n", __func__, __LINE__, vap->u.bss_info.security.mode);
            return webconfig_error_translate_to_easymesh;
       }
       vap_row->num_lnf_radius_akms = len;
       snprintf(vap_row->lnf_radius_passphrase, sizeof(vap_row->lnf_radius_passphrase), "%s", vap->u.bss_info.security.u.key.key);
     */
    return webconfig_error_none;
}

// translate_mesh_backhaul_vap_info_to_em_bss_config() converts mesh_backhaul data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_mesh_backhaul_vap_info_to_em_bss_config(wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t      *vap_row, em_ssid_2_vid_map_info_t  *ssid_vid_map,wifi_platform_property_t *wifi_prop)
{
    wifi_security_modes_t enum_sec;
    int len = 0;

    if (translate_vap_info_to_em_common(vap, iface_map, vap_row,ssid_vid_map, wifi_prop) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }
    vap_row->backhaul_use = true;

    enum_sec = vap->u.bss_info.security.mode;
    if ((key_mgmt_conversion(&enum_sec, &len, ENUM_TO_STRING, 0, (char(*)[])vap_row->backhaul_akm, NULL)) != RETURN_OK) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d failed to convert key mgmt: "
                "security mode 0x%x\n", __func__, __LINE__, vap->u.bss_info.security.mode);
        return webconfig_error_translate_to_easymesh;
    }
    vap_row->num_backhaul_akms = len;
    /* snprintf(vap_row->backhaul_passphrase, sizeof(vap_row->backhaul_passphrase), "%s", vap->u.bss_info.security.u.key.key); */

    return webconfig_error_none;
}

// translate_mesh_sta_info_to_em_bss_config() converts mesh_sta data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_mesh_sta_info_to_em_bss_config(wifi_vap_info_t *vap, const wifi_interface_name_idex_map_t *iface_map, em_bss_info_t      *vap_row, em_ssid_2_vid_map_info_t  *ssid_vid_map,wifi_platform_property_t *wifi_prop)
{

    if (translate_sta_info_to_em_common(vap, iface_map, vap_row, ssid_vid_map, wifi_prop) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    return webconfig_error_none;
}

webconfig_error_t fill_bsta_mld_info_from_vap(em_bsta_mld_info_t *bsta_info,
    const wifi_vap_info_t *vap, const radio_interface_mapping_t *radio_iface_map,
    wifi_platform_property_t *wifi_prop)
{
    static const mac_address_t zero_mac = { 0 };
    const wifi_mld_info_sta_t *sta_mld;
    wifi_multi_link_modes_t mld_modes = 0;
    wifi_radio_capabilities_t *radio_cap;
    mac_addr_str_t mac_str, ruid_mac_str, ap_mld_mac_str;
    em_affiliated_bsta_info_t *affiliated_bsta;
    const radio_interface_mapping_t *link_radio_map;
    unsigned int i, j;

    if (bsta_info == NULL || vap == NULL || radio_iface_map == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: input argument is NULL\n",
            __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    memset(bsta_info, 0, sizeof(*bsta_info));
    sta_mld = &vap->u.sta_info.mld_info;

    if (memcmp(sta_mld->local_addr, zero_mac, sizeof(mac_address_t)) != 0) {
        memcpy(bsta_info->mac_addr, sta_mld->local_addr, sizeof(mac_address_t));
    } else {
        memcpy(bsta_info->mac_addr, sta_mld->common_info.mld_addr, sizeof(mac_address_t));
    }
    to_mac_str(bsta_info->mac_addr, mac_str);
    bsta_info->mac_addr_valid = WiFi_IsValidMacAddr(mac_str) &&
        memcmp(bsta_info->mac_addr, zero_mac, sizeof(mac_address_t)) != 0;

    memcpy(bsta_info->ap_mld_mac_addr, sta_mld->peer_addr, sizeof(mac_address_t));
    to_mac_str(bsta_info->ap_mld_mac_addr, mac_str);
    bsta_info->ap_mld_mac_addr_valid = WiFi_IsValidMacAddr(mac_str) &&
        memcmp(bsta_info->ap_mld_mac_addr, zero_mac, sizeof(mac_address_t)) != 0;

    if (wifi_prop != NULL) {
        radio_cap = get_radio_cap_from_radio_index(wifi_prop, vap->radio_index);
        if (radio_cap != NULL) {
            mld_modes = radio_cap->mldOperationalCap;
        } else {
            wifi_util_error_print(WIFI_WEBCONFIG,
                "%s:%d: No radio capabilities found for radio_index=%u\n", __func__, __LINE__,
                vap->radio_index);
        }
    }
    bsta_info->str = (mld_modes & STR) != 0;
    bsta_info->nstr = (mld_modes & NSTR) != 0;
    bsta_info->emlsr = (mld_modes & eMLSR) != 0;
    bsta_info->emlmr = (mld_modes & eMLMR) != 0;

    if (sta_mld->num_links > MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid MLD link count:%u\n", __func__,
            __LINE__, sta_mld->num_links);
        return webconfig_error_translate_to_easymesh;
    }

    for (i = 0; i < sta_mld->num_links; i++) {
        const wifi_mld_link_info_t *link_info = &sta_mld->links[i];
        if (memcmp(link_info->sta_link_addr, zero_mac, sizeof(mac_address_t)) == 0) {
            continue;
        }
        link_radio_map = NULL;
        for (j = 0; wifi_prop != NULL &&
             j < sizeof(wifi_prop->radio_interface_map) / sizeof(wifi_prop->radio_interface_map[0]);
             j++) {
            if (wifi_prop->radio_interface_map[j].radio_index == link_info->radio_index) {
                link_radio_map = &wifi_prop->radio_interface_map[j];
                break;
            }
        }
        if (link_radio_map == NULL) {
            continue;
        }
        affiliated_bsta = &bsta_info->affiliated_bsta[bsta_info->num_affiliated_bsta];
        if (mac_address_from_name(link_radio_map->interface_name, affiliated_bsta->ruid.mac) != 0) {
            wifi_util_error_print(WIFI_WEBCONFIG,
                "%s:%d: Unable to resolve radio interface %s\n", __func__, __LINE__,
                link_radio_map->interface_name);
            return webconfig_error_translate_to_easymesh;
        }
        snprintf(affiliated_bsta->ruid.name, sizeof(affiliated_bsta->ruid.name), "%s",
            link_radio_map->radio_name);
        memcpy(affiliated_bsta->mac_addr, link_info->sta_link_addr, sizeof(mac_address_t));
        to_mac_str(affiliated_bsta->mac_addr, mac_str);
        affiliated_bsta->mac_addr_valid = WiFi_IsValidMacAddr(mac_str) &&
            memcmp(affiliated_bsta->mac_addr, zero_mac, sizeof(mac_address_t)) != 0;
        wifi_util_dbg_print(WIFI_WEBCONFIG,
            "%s:%d: BSTA vap:%s affiliated:%u radio_index:%u interface:%s "
            "RUID:%s link_mac:%s valid:%d\n",
            __func__, __LINE__, vap->vap_name, bsta_info->num_affiliated_bsta,
            link_info->radio_index, link_radio_map->interface_name,
            to_mac_str(affiliated_bsta->ruid.mac, ruid_mac_str), mac_str,
            affiliated_bsta->mac_addr_valid);
        bsta_info->num_affiliated_bsta++;
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s:%d: BSTA translated vap:%s MLD_MAC:%s valid:%d AP_MLD_MAC:%s valid:%d "
        "STR:%d NSTR:%d EMLSR:%d EMLMR:%d affiliated:%u\n",
        __func__, __LINE__, vap->vap_name, to_mac_str(bsta_info->mac_addr, mac_str),
        bsta_info->mac_addr_valid, to_mac_str(bsta_info->ap_mld_mac_addr, ap_mld_mac_str),
        bsta_info->ap_mld_mac_addr_valid, bsta_info->str, bsta_info->nstr, bsta_info->emlsr,
        bsta_info->emlmr, bsta_info->num_affiliated_bsta);

    return webconfig_error_none;
}

static webconfig_error_t update_bsta_mld_info_for_vap(webconfig_external_easymesh_t *proto,
    const wifi_vap_info_t *vap, const radio_interface_mapping_t *radio_iface_map,
    wifi_platform_property_t *wifi_prop)
{
    em_bsta_mld_info_t bsta_info;
    webconfig_error_t ret;

    if (proto == NULL || vap == NULL || radio_iface_map == NULL || wifi_prop == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: input argument is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_to_easymesh;
    }
    if (is_vap_mesh_sta(wifi_prop, vap->vap_index) != TRUE ||
        vap->u.sta_info.mld_info.common_info.mld_enable != true) {
        return webconfig_error_none;
    }

    ret = fill_bsta_mld_info_from_vap(&bsta_info, vap, radio_iface_map, wifi_prop);
    if (ret != webconfig_error_none) {
        return ret;
    }
    if (proto->update_bsta_mld_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: update_bsta_mld_info callback is NULL\n",
            __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto->update_bsta_mld_info(proto->data_model, &bsta_info);
    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: BSTA MLD info updated for vap %s\n", __func__,
        __LINE__, vap->vap_name);
    return webconfig_error_none;
}

webconfig_error_t fill_ap_mld_info_from_vap(em_ap_mld_info_t *ap_info, wifi_vap_info_t *vap,
    radio_interface_mapping_t *radio_iface_map, wifi_platform_property_t *wifi_prop)
{
    mac_addr_str_t mld_mac_str, bssid_str;
    static const mac_address_t zero_mac = { 0 };
    wifi_multi_link_modes_t mld_modes;
    wifi_radio_capabilities_t *radio_cap;
    em_affiliated_ap_info_t *aff;

    if (ap_info == NULL || vap == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: input argument is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    memset(ap_info, 0, sizeof(em_ap_mld_info_t));

    to_mac_str(vap->u.bss_info.mld_info.common_info.mld_addr, mld_mac_str);
    if (WiFi_IsValidMacAddr(mld_mac_str) &&
        memcmp(vap->u.bss_info.mld_info.common_info.mld_addr, zero_mac, sizeof(mac_address_t)) !=
            0) {
        ap_info->mac_addr_valid = true;
    } else {
        ap_info->mac_addr_valid = false;
    }
    memcpy(&ap_info->mac_addr, vap->u.bss_info.mld_info.common_info.mld_addr,
        sizeof(mac_address_t));
    snprintf(ap_info->ssid, sizeof(ap_info->ssid), "%s", vap->u.bss_info.ssid);
    ap_info->haul_type = em_haul_type_max;
    convert_vap_name_to_hault_type(&ap_info->haul_type, (char *)vap->vap_name);
    if (ap_info->haul_type >= em_haul_type_max) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Cannot determine haul type for vap %s\n",
            __func__, __LINE__, vap->vap_name);
        return webconfig_error_translate_to_easymesh;
    }

    if (wifi_prop != NULL) {
        radio_cap = get_radio_cap_from_radio_index(wifi_prop, vap->radio_index);
        if (radio_cap != NULL) {
            mld_modes = radio_cap->mldOperationalCap;
            ap_info->str = (mld_modes & STR) != 0;
            ap_info->nstr = (mld_modes & NSTR) != 0;
            ap_info->emlsr = (mld_modes & eMLSR) != 0;
            ap_info->emlmr = (mld_modes & eMLMR) != 0;
        } else {
            wifi_util_error_print(WIFI_WEBCONFIG,
                "%s:%d: No radio capabilities found for radio_index=%u\n", __func__, __LINE__,
                vap->radio_index);
        }
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s:%d: Updating AP info for ssid=\"%s\" bssid=%s vap_name=%s str=%d nstr=%d emlsr=%d "
        "emlmr=%d\n",
        __func__, __LINE__, vap->u.bss_info.ssid, mld_mac_str, vap->vap_name, ap_info->str,
        ap_info->nstr, ap_info->emlsr, ap_info->emlmr);

    ap_info->num_affiliated_ap++;
    aff = &ap_info->affiliated_ap[0];
    memset(aff, 0, sizeof(*aff));

    to_mac_str(vap->u.bss_info.bssid, bssid_str);
    if (WiFi_IsValidMacAddr(bssid_str) &&
        memcmp(vap->u.bss_info.bssid, zero_mac, sizeof(mac_address_t)) != 0) {
        aff->mac_addr_valid = true;
    } else {
        aff->mac_addr_valid = false;
    }

    if (vap->u.bss_info.mld_info.common_info.mld_link_id >= 0 &&
        vap->u.bss_info.mld_info.common_info.mld_link_id <= 14) {
        aff->link_id_valid = true;
    } else {
        aff->link_id_valid = false;
    }
    snprintf(aff->ruid.name, sizeof(aff->ruid.name), "%s", radio_iface_map->radio_name);
    mac_address_from_name(radio_iface_map->interface_name, aff->ruid.mac);
    memcpy(&aff->mac_addr, &vap->u.bss_info.bssid, sizeof(mac_address_t));
    aff->link_id = vap->u.bss_info.mld_info.common_info.mld_link_id;

    return webconfig_error_none;
}

webconfig_error_t update_vap_with_ap_mld_info(wifi_vap_info_t *vap,
    webconfig_external_easymesh_t *proto, radio_interface_mapping_t *radio_iface_map)
{
    char bssid_mac_str[32] = {};
    em_haul_type_t haul_type;
    em_ap_mld_info_t *ap_mld_info;
    mac_address_t vap_ruid_mac;
    unsigned int i;

    uint8_mac_to_string_mac(vap->u.bss_info.bssid, bssid_mac_str);

    // Default to disabled; based on AP MLD info enable MLD.
    vap->u.bss_info.mld_info.common_info.mld_enable = false;

    haul_type = em_haul_type_max;
    convert_vap_name_to_hault_type(&haul_type, (char *)vap->vap_name);
    if (haul_type >= em_haul_type_max) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: No valid haul type for vap_name=%s\n",
            __func__, __LINE__, vap->vap_name);
        return webconfig_error_translate_from_easymesh;
    }

    ap_mld_info = proto->get_ap_mld_frm_haul_type(proto->data_model, haul_type);
    if (ap_mld_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,
            "%s:%d: No AP MLD information available for haul_type=%d vap_name=%s bssid=%s\n",
            __func__, __LINE__, haul_type, vap->vap_name, bssid_mac_str);
        return webconfig_error_translate_from_easymesh;
    }

    // Require at least one advertised MLD mode before enabling this VAP.
    if (!ap_mld_info->str && !ap_mld_info->nstr && !ap_mld_info->emlsr && !ap_mld_info->emlmr) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,
            "%s:%d: No AP MLD modes for haul_type=%d vap_name=%s; leaving MLD disabled\n", __func__,
            __LINE__, haul_type, vap->vap_name);
        return webconfig_error_none;
    }

    // Match this radio to an affiliated AP and apply its valid link ID.
    if (mac_address_from_name(radio_iface_map->interface_name, vap_ruid_mac) != 0) {
        wifi_util_error_print(WIFI_WEBCONFIG,
            "%s:%d: Unable to resolve radio interface %s\n", __func__, __LINE__,
            radio_iface_map->interface_name);
        return webconfig_error_translate_from_easymesh;
    }
    for (i = 0; i < ap_mld_info->num_affiliated_ap; i++) {
        if (memcmp(ap_mld_info->affiliated_ap[i].ruid.mac, vap_ruid_mac, sizeof(mac_address_t)) ==
            0) {
            vap->u.bss_info.mld_info.common_info.mld_enable = true;
            if (ap_mld_info->affiliated_ap[i].link_id_valid) {
                vap->u.bss_info.mld_info.common_info.mld_link_id =
                    ap_mld_info->affiliated_ap[i].link_id;
            }
            break;
        }
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG,
        "%s:%d: AP MLD update: haul_type=%d vap_name=%s ssid=%s bssid=%s radio_index=%d "
        "mld_enable=%d link_id=%d modes(str=%d nstr=%d emlsr=%d emlmr=%d)\n",
        __func__, __LINE__, haul_type, vap->vap_name, vap->u.bss_info.ssid, bssid_mac_str,
        vap->radio_index, vap->u.bss_info.mld_info.common_info.mld_enable,
        vap->u.bss_info.mld_info.common_info.mld_link_id, ap_mld_info->str, ap_mld_info->nstr,
        ap_mld_info->emlsr, ap_mld_info->emlmr);

    return webconfig_error_none;
}

// translate_vap_object_to_easymesh_for_dml() converts DML data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_vap_object_to_easymesh_for_dml(webconfig_subdoc_data_t *data)
{
    em_bss_info_t *em_bss_info;
    wifi_vap_info_map_t *vap_map;
    em_ssid_2_vid_map_info_t *ssid_vid_map = NULL;
    em_ssid_2_vid_map_info_t *ssid_vid_row = NULL;
    webconfig_external_easymesh_t *proto;
    webconfig_subdoc_decoded_data_t *decoded_params;
    wifi_interface_name_idex_map_t *iface_map;
    radio_interface_mapping_t *radio_iface_map;
    wifi_vap_info_t *vap;
    unsigned int i = 0,j = 0, k = 0, num_bss = 0, radio_index = 0;
    rdk_wifi_radio_t *radio;
    mac_address_t rmac;
    webconfig_error_t ret = webconfig_error_none;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_translate_to_easymesh;
    }

    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    proto->set_num_radio(proto->data_model, decoded_params->num_radios);
    //Get the number of radios
    for (i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        vap_map = &radio->vaps.vap_map;
        radio_index = convert_radio_name_to_radio_index(decoded_params->radios[i].name);
        radio_iface_map = NULL;
        for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }
        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
                __func__, __LINE__, radio_index);
            return webconfig_error_translate_to_easymesh;
        }
        mac_address_from_name(radio_iface_map->interface_name, rmac);
        for (j = 0; j < radio->vaps.num_vaps; j++) {
            //Get the corresponding vap
            vap = &vap_map->vap_array[j];

            wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: vap->vap_name:%s \r\n", __func__, __LINE__, vap->vap_name);
            if (is_vap_hotspot(wifi_prop,vap->vap_index) == true) {
                continue;
            }
            iface_map = NULL;
            for (k = 0; k < (sizeof(wifi_prop->interface_map)/sizeof(wifi_interface_name_idex_map_t)); k++) {
                if (wifi_prop->interface_map[k].index == vap->vap_index) {
                    iface_map = &(wifi_prop->interface_map[k]);
                    break;
                }
            }
            if (iface_map == NULL) {
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the interface map entry for %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_to_easymesh;
            }
            em_bss_info =  (em_bss_info_t *)(proto->get_bss_info(proto->data_model, num_bss));
            if (em_bss_info == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Cannot find bss info for index %d\n", __func__, __LINE__, vap->vap_index);
                continue;
            }
            num_bss++;
            proto->set_num_bss(proto->data_model, num_bss);
            memcpy(&em_bss_info->ruid.mac,&rmac,sizeof(mac_address_t));
            // please move this code to specific vap function like ovsdb_translator
            if (is_vap_private(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_private_vap_info_to_em_bss_config(vap, iface_map, em_bss_info, ssid_vid_map, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of private vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_xhs(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_xhs_vap_info_to_em_bss_config(vap, iface_map, em_bss_info, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of iot vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_lnf_psk(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_lnf_psk_vap_info_to_em_bss_config(vap, iface_map, em_bss_info,ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf psk vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_lnf_radius(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_lnf_radius_vap_info_to_em_bss_config(vap, iface_map, em_bss_info, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf radius vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_mesh_backhaul(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_mesh_backhaul_vap_info_to_em_bss_config(vap, iface_map, em_bss_info, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of backhaul vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_mesh_sta_info_to_em_bss_config(vap, iface_map, em_bss_info, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of mesh sta vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
#ifdef UWM_CTRL_WPS_SUPPORT
            } else if (is_vap_onboarding(wifi_prop, vap->vap_index) == TRUE) {
                // Onboarding VAPs (AP.5/AP.6) have no em_bss_info row, skip them
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Dedicated onboarding: skipping onboarding VAP %s (idx %d) in vap->EM translate\n",
                    __func__, __LINE__, vap->vap_name, vap->vap_index);
                continue;
#endif /* UWM_CTRL_WPS_SUPPORT */
            } else {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unknown vap type %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_to_easymesh;
            }

            if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == FALSE) {
                fill_eht_ops_from_radio(&radio->oper,
                    (radio_index < MAX_NUM_RADIOS) ? &wifi_prop->radiocap[radio_index] : NULL,
                    &em_bss_info->eht_ops);
            }

            if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
                ret = update_bsta_mld_info_for_vap(proto, vap, radio_iface_map, wifi_prop);
                if (ret != webconfig_error_none) {
                    return ret;
                }
            }
        }
    }
    return webconfig_error_none;
}

//translate_vap_object_to_easymesh_bss_info() converts data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_vap_object_to_easymesh_bss_info(webconfig_subdoc_data_t *data,char *vap_name)
{
    em_bss_info_t *vap_info_row;
    em_ssid_2_vid_map_info_t *ssid_vid_row = NULL;
    mac_address_t rmac;
    wifi_vap_info_map_t *vap_map;
    webconfig_external_easymesh_t *proto;
    webconfig_subdoc_decoded_data_t *decoded_params;
    wifi_interface_name_idex_map_t *iface_map;
    radio_interface_mapping_t *radio_iface_map;
    wifi_vap_info_t *vap;
    webconfig_error_t ret = webconfig_error_none;
    unsigned int i = 0,j = 0, k = 0, count = 0, radio_index = 0;
    rdk_wifi_radio_t *radio;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    //Get the number of radios
    for (i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        vap_map = &radio->vaps.vap_map;
        radio_index = convert_radio_name_to_radio_index(decoded_params->radios[i].name);
        radio_iface_map = NULL;
        for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }
        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
                __func__, __LINE__, radio_index);
            return webconfig_error_translate_to_easymesh;
        }
        mac_address_from_name(radio_iface_map->interface_name, rmac);
        for (j = 0; j < radio->vaps.num_vaps; j++) {
            //Get the corresponding vap
            vap = &vap_map->vap_array[j];
            if (strstr(vap->vap_name,vap_name) == false) {
                continue;
            }
            iface_map = NULL;
            for (k = 0; k < (sizeof(wifi_prop->interface_map)/sizeof(wifi_interface_name_idex_map_t)); k++) {
                if (wifi_prop->interface_map[k].index == vap->vap_index) {
                    iface_map = &(wifi_prop->interface_map[k]);
                    break;
                }
            }
            if (iface_map == NULL) {
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the interface map entry for %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_to_easymesh;
            }
            vap_info_row = proto->get_bss_info(proto->data_model, count);
            if (vap_info_row == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Cannot find the bssid\n", __func__, __LINE__);
                continue;
            }
            count++;
            proto->set_num_bss(proto->data_model, count);
            memcpy(&vap_info_row->ruid.mac,&rmac,sizeof(mac_address_t));
            // please move this code to specific vap function like ovsdb_translator
            if (is_vap_private(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_private_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of private vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_xhs(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_xhs_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row,  wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of iot vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_lnf_psk(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_lnf_psk_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row,  wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf psk vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_lnf_radius(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_lnf_radius_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf radius vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_mesh_backhaul(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_mesh_backhaul_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of backhaul vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_mesh_sta_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of mesh sta vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
#ifdef UWM_CTRL_WPS_SUPPORT
            } else if (is_vap_onboarding(wifi_prop, vap->vap_index) == TRUE) {
                // Onboarding VAPs (AP.5/AP.6) have no em_bss_info row, skip them
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Dedicated onboarding: skipping onboarding VAP %s (idx %d) in vap->EM translate\n",
                    __func__, __LINE__, vap->vap_name, vap->vap_index);
                continue;
#endif /* UWM_CTRL_WPS_SUPPORT */
            } else {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unknown vap type %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_to_easymesh;
            }

            if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == FALSE) {
                fill_eht_ops_from_radio(&radio->oper,
                    (radio_index < MAX_NUM_RADIOS) ? &wifi_prop->radiocap[radio_index] : NULL,
                    &vap_info_row->eht_ops);
            } else {
                ret = update_bsta_mld_info_for_vap(proto, vap, radio_iface_map, wifi_prop);
                if (ret != webconfig_error_none) {
                    return ret;
                }
            }
        }
    }
    return webconfig_error_none;
}

//translate_per_radio_vap_object_to_easymesh_bss_info() converts data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_per_radio_vap_object_to_easymesh_bss_info(webconfig_subdoc_data_t *data, wifi_freq_bands_t freq_band)
{
    em_bss_info_t *vap_info_row;
    em_ssid_2_vid_map_info_t *ssid_vid_row = NULL;
    wifi_vap_info_map_t *vap_map;
    webconfig_external_easymesh_t *proto;
    webconfig_subdoc_decoded_data_t *decoded_params;
    wifi_vap_info_t *vap;
    wifi_interface_name_idex_map_t *iface_map;
    radio_interface_mapping_t *radio_iface_map;
    mac_address_t rmac;
    unsigned int i = 0,j = 0, k = 0, count = 0, radio_index = 0;
    rdk_wifi_radio_t *radio;
    wifi_radio_operationParam_t *oper_param;
    webconfig_error_t ret = webconfig_error_none;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    //Get the number of radios
    for (i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        vap_map = &radio->vaps.vap_map;
        oper_param = &decoded_params->radios[i].oper;
        if (oper_param->band != freq_band) {
            continue;
        }
        radio_index = convert_radio_name_to_radio_index(decoded_params->radios[i].name);
        radio_iface_map = NULL;
        for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }
        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
                __func__, __LINE__, radio_index);
            return webconfig_error_translate_to_easymesh;
        }
        mac_address_from_name(radio_iface_map->interface_name, rmac);
        for (j = 0; j < radio->vaps.num_vaps; j++) {
            //Get the corresponding vap
            vap = &vap_map->vap_array[j];
            /* Hotspot vaps have no dispatch branch below and would abort the
               whole subdoc; skip them like the DML loop does. */
            if (is_vap_hotspot(wifi_prop, vap->vap_index) == TRUE) {
                continue;
            }
            iface_map = NULL;
            for (k = 0; k < (sizeof(wifi_prop->interface_map)/sizeof(wifi_interface_name_idex_map_t)); k++) {
                if (wifi_prop->interface_map[k].index == vap->vap_index) {
                    iface_map = &(wifi_prop->interface_map[k]);
                    break;
                }
            }
            if (iface_map == NULL) {
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the interface map entry for %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_to_easymesh;
            }
            vap_info_row = proto->get_bss_info(proto->data_model, count);
            if (vap_info_row == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Cannot find the bssid\n", __func__, __LINE__);
                continue;
            }
            count++;
            proto->set_num_bss(proto->data_model, count);
            memcpy(&vap_info_row->ruid.mac,&rmac,sizeof(mac_address_t));
            // please move this code to specific vap function like ovsdb_translator
            if (is_vap_private(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_private_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of private vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_xhs(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_xhs_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row,  wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of iot vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_lnf_psk(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_lnf_psk_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row,  wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf psk vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_lnf_radius(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_lnf_radius_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf radius vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else  if (is_vap_mesh_backhaul(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_mesh_backhaul_vap_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of backhaul vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
            } else if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_mesh_sta_info_to_em_bss_config(vap, iface_map, vap_info_row, ssid_vid_row, wifi_prop) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of mesh sta vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_to_easymesh;
                }
#ifdef UWM_CTRL_WPS_SUPPORT
            } else if (is_vap_onboarding(wifi_prop, vap->vap_index) == TRUE) {
                // Onboarding VAPs (AP.5/AP.6) have no em_bss_info row, skip them
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Dedicated onboarding: skipping onboarding VAP %s (idx %d) in vap->EM translate\n",
                    __func__, __LINE__, vap->vap_name, vap->vap_index);
                continue;
#endif /* UWM_CTRL_WPS_SUPPORT */
            } else {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unknown vap type %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_to_easymesh;
            }

            if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == FALSE) {
                fill_eht_ops_from_radio(&radio->oper,
                    (radio_index < MAX_NUM_RADIOS) ? &wifi_prop->radiocap[radio_index] : NULL,
                    &vap_info_row->eht_ops);
            }

            if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
                ret = update_bsta_mld_info_for_vap(proto, vap, radio_iface_map, wifi_prop);
                if (ret != webconfig_error_none) {
                    return ret;
                }
            } else {
                if (vap->u.bss_info.mld_info.common_info.mld_enable == true) {
                    em_ap_mld_info_t ap_info;
                    ret = fill_ap_mld_info_from_vap(&ap_info, vap, radio_iface_map, wifi_prop);
                    if (ret == webconfig_error_none) {
                        proto->update_ap_mld_info(proto->data_model, &ap_info);
                        wifi_util_dbg_print(WIFI_WEBCONFIG,
                            "%s:%d: AP MLD info updated successfully for vap %s\n", __func__,
                            __LINE__, vap->vap_name);
                    }
                } else {
                    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: AP MLD is not enabled on vap %s\n",
                        __func__, __LINE__, vap->vap_name);
                }
            }
        }
    }
    return webconfig_error_none;
}

#ifdef EM_APP
// translate_beacon_report_object_to_easymesh_sta_info() converts data elements of
// sta_beacon_report_reponse_t to em_sta_info_t of  easymesh
webconfig_error_t translate_beacon_report_object_to_easymesh_sta_info(webconfig_subdoc_data_t *data)
{
    em_sta_info_t em_sta_dev_info;
    webconfig_external_easymesh_t *proto;
    em_bss_info_t *bss_info = NULL;
    em_bss_info_t *candidate;
    int vap_index = 0;
    unsigned int num_bss = 0, i = 0;
    webconfig_subdoc_decoded_data_t *params = &data->u.decoded;

    if (params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: decoded_params is NULL\n", __func__,
            __LINE__);
        return webconfig_error_decode;
    }

    vap_index = params->sta_beacon_report.ap_index;

    proto = (webconfig_external_easymesh_t *)params->external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: external_protos is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    /* Iterate UWM BSS list matching on vap_index (not array index) */
    num_bss = proto->get_num_bss(proto->data_model);
    for (i = 0; i < num_bss; i++) {
        candidate = proto->get_bss_info(proto->data_model, i);
        if (candidate != NULL && (int)candidate->vap_index == vap_index) {
            bss_info = candidate;
            break;
        }
    }

    if (bss_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: no BSS found for vap_index %d (num_bss=%u)\n",
            __func__, __LINE__, vap_index, num_bss);
        return webconfig_error_translate_to_easymesh;
    }

    memset(&em_sta_dev_info, 0, sizeof(em_sta_info_t));
    memcpy(em_sta_dev_info.id, params->sta_beacon_report.mac_addr, sizeof(mac_address_t));
    memcpy(em_sta_dev_info.bssid, bss_info->bssid.mac, sizeof(mac_address_t));
    memcpy(em_sta_dev_info.radiomac, bss_info->ruid.mac, sizeof(mac_address_t));
    em_sta_dev_info.beacon_report_len = params->sta_beacon_report.data_len;
    em_sta_dev_info.num_beacon_meas_report = params->sta_beacon_report.num_br_data;

    if (params->sta_beacon_report.data != NULL && params->sta_beacon_report.data_len > 0) {
        memcpy(em_sta_dev_info.beacon_report_elem, params->sta_beacon_report.data,
            params->sta_beacon_report.data_len);
    }

    proto->put_sta_info(proto->data_model, &em_sta_dev_info, em_target_sta_map_consolidated);

    return webconfig_error_none;
}
#endif

// translate_em_common_to_vap_info_common() converts common data elements of em_bss_info_t to wifi_vap_info_t  of Onewifi
webconfig_error_t translate_em_common_to_vap_info_common( wifi_vap_info_t *vap, const em_bss_info_t *vap_row)
{
    if ((vap_row == NULL) || (vap == NULL)) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: input argument is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_from_easymesh;
    }
    if (vap->vap_mode != wifi_vap_mode_ap) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: vap_mode:%d is not wifi_vap_mode_ap.\n",
            __func__, __LINE__, vap->vap_mode);
        return webconfig_error_translate_from_easymesh;
    }

    vap->u.bss_info.enabled = vap_row->enabled ;
    snprintf(vap->u.bss_info.ssid, sizeof(vap->u.bss_info.ssid), "%s", vap_row->ssid);

    memset(vap->u.bss_info.vendor_elements, 0, sizeof(vap->u.bss_info.vendor_elements));
    memcpy(vap->u.bss_info.vendor_elements, vap_row->vendor_elements, vap_row->vendor_elements_len);
    vap->u.bss_info.vendor_elements_len = vap_row->vendor_elements_len;

    return webconfig_error_none;
}

// translate_em_common_to_sta_info_common() converts common data elements of em_bss_info_t to wifi_vap_info_t  of Onewifi
webconfig_error_t translate_em_common_to_sta_info_common(wifi_vap_info_t *vap, const em_bss_info_t *vap_row)
{


    if ((vap_row == NULL) || (vap == NULL)) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: input argument is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    vap->u.sta_info.enabled = vap_row->enabled;

    // Copy basic info
    snprintf(vap->u.sta_info.ssid, sizeof(vap->u.sta_info.ssid), "%s", vap_row->ssid);
    memcpy(vap->u.sta_info.bssid, vap_row->bssid.mac, sizeof(mac_address_t));

    /*
    if ((key_mgmt_conversion(&enum_sec, &len, STRING_TO_ENUM, vap_row->num_fronthaul_akms, (char(*)[])vap_row->fronthaul_akm)) != RETURN_OK) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d failed top convert key mgmt: "
                "security mode 0x%x\n", __func__, __LINE__, vap->u.sta_info.security.mode);
        return webconfig_error_translate_from_easymesh;
    }

    vap->u.sta_info.security.mode = enum_sec;

    // Copy Passphrase
    snprintf(vap->u.sta_info.security.u.key.key, sizeof(vap->u.sta_info.security.u.key.key), "%s", vap_row->mesh_sta_passphrase);
    */
    return webconfig_error_none;
}
// translate_em_bss_to_private_vap_info() em_bss_info_t data elements of wifi_vap_info_t of Onewifi for private vaps
webconfig_error_t translate_em_bss_to_private_vap_info(wifi_vap_info_t *vap, const em_bss_info_t *vap_row)
{
    if (translate_em_common_to_vap_info_common(vap, vap_row) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    // By default, the VAP remains disabled and will be enabled dynamically depending on the HAULTYPE configuration.
    vap->u.bss_info.enabled = false;

    /*
        if ((key_mgmt_conversion(&enum_sec, &len, STRING_TO_ENUM, vap_row->num_fronthaul_akms, (char(*)[])vap_row->fronthaul_akm)) != RETURN_OK) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: key mgmt conversion failed. wpa_key_mgmt '%s'\n", __func__, __LINE__,
                    (vap_row->fronthaul_akm[0]) ? vap_row->fronthaul_akm[0]: "NULL");
            return webconfig_error_translate_from_easymesh;
        }

        snprintf(vap->u.bss_info.security.u.key.key, sizeof(vap->u.bss_info.security.u.key.key), "%s", vap_row->fronthaul_passphrase);
        vap->u.bss_info.security.mode = enum_sec;
     */

    return webconfig_error_none;
}

// translate_em_bss_to_xhs_vap_info() em_bss_info_t data elements of wifi_vap_info_t of Onewifi for xhs vaps
webconfig_error_t translate_em_bss_to_xhs_vap_info(wifi_vap_info_t *vap,  const em_bss_info_t *vap_row)
{
    if (translate_em_common_to_vap_info_common(vap, vap_row) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    // By default, the VAP remains disabled and will be enabled dynamically depending on the HAULTYPE configuration.
    vap->u.bss_info.enabled = false;

    /*
        if ((key_mgmt_conversion(&enum_sec, &len, STRING_TO_ENUM, vap_row->num_xhs_akms, (char(*)[])vap_row->xhs_akm)) != RETURN_OK) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: key mgmt conversion failed. wpa_key_mgmt '%s'\n", __func__, __LINE__,
                    (vap_row->xhs_akm[0]) ? vap_row->xhs_akm[0]: "NULL");
            return webconfig_error_translate_from_easymesh;
        }

        snprintf(vap->u.bss_info.security.u.key.key, sizeof(vap->u.bss_info.security.u.key.key), "%s", vap_row->xhs_passphrase);
        vap->u.bss_info.security.mode = enum_sec;
     */
    return webconfig_error_none;
}

// translate_em_bss_to_lnf_psk_vap_info() em_bss_info_t data elements of wifi_vap_info_t of Onewifi for lnf_psk vaps
webconfig_error_t translate_em_bss_to_lnf_psk_vap_info(wifi_vap_info_t *vap, const em_bss_info_t *vap_row)
{

    if (translate_em_common_to_vap_info_common(vap, vap_row) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    // By default, the VAP remains disabled and will be enabled dynamically depending on the HAULTYPE configuration.
    vap->u.bss_info.enabled = false;

    /*
        if ((key_mgmt_conversion(&enum_sec, &len, STRING_TO_ENUM, vap_row->num_lnf_psk_akms, (char(*)[])vap_row->lnf_psk_akm)) != RETURN_OK) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: key mgmt conversion failed. wpa_key_mgmt '%s'\n", __func__, __LINE__,
                    (vap_row->lnf_psk_akm[0]) ? vap_row->lnf_psk_akm[0]: "NULL");
            return webconfig_error_translate_from_easymesh;
        }

        snprintf(vap->u.bss_info.security.u.key.key, sizeof(vap->u.bss_info.security.u.key.key), "%s", vap_row->lnf_psk_passphrase);
        vap->u.bss_info.security.mode = enum_sec;
     */
    return webconfig_error_none;
}

// translate_em_bss_to_lnf_radius_vap_info() em_bss_info_t data elements of wifi_vap_info_t of Onewifi for lnf_radius vaps
webconfig_error_t translate_em_bss_to_lnf_radius_vap_info(wifi_vap_info_t *vap, const em_bss_info_t *vap_row)
{

    if (translate_em_common_to_vap_info_common(vap, vap_row) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    // By default, the VAP remains disabled and will be enabled dynamically depending on the HAULTYPE configuration.
    vap->u.bss_info.enabled = false;

    /*
        if ((key_mgmt_conversion(&enum_sec, &len, STRING_TO_ENUM, vap_row->num_lnf_radius_akms, (char(*)[])vap_row->lnf_radius_akm)) != RETURN_OK) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: key mgmt conversion failed. wpa_key_mgmt '%s'\n", __func__, __LINE__,
                    (vap_row->lnf_radius_akm[0]) ? vap_row->lnf_radius_akm[0]: "NULL");
            return webconfig_error_translate_from_easymesh;
        }

        snprintf(vap->u.bss_info.security.u.key.key, sizeof(vap->u.bss_info.security.u.key.key), "%s", vap_row->lnf_radius_passphrase);
        vap->u.bss_info.security.mode = enum_sec;
     */
    return webconfig_error_none;
}
// translate_em_bss_to_mesh_backhaul_vap_info() em_bss_info_t data elements of wifi_vap_info_t of Onewifi for mesh_backhaul vaps
webconfig_error_t translate_em_bss_to_mesh_backhaul_vap_info(wifi_vap_info_t *vap, const em_bss_info_t *vap_row)
{

    if (translate_em_common_to_vap_info_common(vap, vap_row) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    /*
    if ((key_mgmt_conversion(&enum_sec, &len, STRING_TO_ENUM, vap_row->num_backhaul_akms, (char(*)[])vap_row->backhaul_akm)) != RETURN_OK) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: key mgmt conversion failed. wpa_key_mgmt '%s'\n", __func__, __LINE__,
                (vap_row->backhaul_akm[0]) ? vap_row->backhaul_akm[0]: "NULL");
        return webconfig_error_translate_from_easymesh;
    }

    vap->u.bss_info.security.mode = enum_sec;
    snprintf(vap->u.bss_info.security.u.key.key, sizeof(vap->u.bss_info.security.u.key.key), "%s", vap_row->backhaul_passphrase);
    */

    return webconfig_error_none;
}

// translate_em_bss_to_mesh_sta_info() em_bss_info_t data elements of wifi_vap_info_t of Onewifi for mesh_sta vaps
webconfig_error_t translate_em_bss_to_mesh_sta_info(wifi_vap_info_t *vap, const em_bss_info_t *vap_row)
{


    if (translate_em_common_to_sta_info_common(vap, vap_row) != webconfig_error_none) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation failed for common\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    return webconfig_error_none;
}

//TO-DO
//Converting data elements of radio diag stats to easymesh structure   
/*webconfig_error_t translate_radiodiag_stats_to_easymesh(webconfig_subdoc_data_t *data)
{
    webconfig_subdoc_decoded_data_t *decoded_params;
    webconfig_external_easymesh_t *proto;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *) data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    if (decoded_params->num_radios > MAX_NUM_RADIOS || decoded_params->num_radios < MIN_NUM_RADIOS) {
        wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    wifi_provider_response_t *radiodiag_stats = decoded_params->collect_stats.stats;
    radio_data_t *diag_stats = radiodiag_stats->stat_pointer;

    em_radio_info_t *radio_info = proto->get_radio_info(proto->data_model, radiodiag_stats->args.radio_index);

    for (int i = 0; i < sizeof(radio_info->ap_ext_metric.uni_bytes_sent); i++) {
        radio_info->ap_ext_metric.uni_bytes_sent[i] = (unsigned char)(diag_stats->radio_BytesSent >> (i * 8));
    }

    for (int i = 0; i < sizeof(radio_info->ap_ext_metric.uni_bytes_recv); i++) {
        radio_info->ap_ext_metric.uni_bytes_recv[i] = (unsigned char)(diag_stats->radio_BytesReceived >> (i * 8));
    }

    return webconfig_error_none;
}
*/

//translating easymesh bss info to onewifi for each vap in a radio
webconfig_error_t translate_from_easymesh_bssinfo_to_vap_per_radio(webconfig_subdoc_data_t *data)
{
    em_bss_info_t *vap_info_row;
    wifi_vap_info_map_t *vap_map;
    webconfig_external_easymesh_t *proto;
    webconfig_subdoc_decoded_data_t *decoded_params;
    wifi_vap_info_t *vap;
    unsigned int j = 0, k = 0, radio_index = 0;
    rdk_wifi_radio_t *radio;
    decoded_params = &data->u.decoded;
    radio_interface_mapping_t *radio_iface_map;
    m2ctrl_radioconfig *radio_config;
    em_haul_type_t haultype;
    webconfig_error_t ret = webconfig_error_none;

    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    radio_config = proto->m2ctrl_radioconfig;
    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;

    if (data->type == webconfig_subdoc_type_vap_24G) {
        radio_index = 0;
    } else if (data->type == webconfig_subdoc_type_vap_5G) {
        radio_index = 1;
    } else {
        radio_index = 2;
    }

    radio = &decoded_params->radios[radio_index];

    //radio_index = convert_radio_name_to_radio_index(decoded_params->radios[0].name);
    radio_iface_map = NULL;
    for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
        if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
            radio_iface_map = &(wifi_prop->radio_interface_map[k]);
            break;
        }
    }
    if (radio_iface_map == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
            __func__, __LINE__, radio_index);
        return webconfig_error_translate_from_easymesh;
    }
    vap_map = &radio->vaps.vap_map;
    for (j = 0; j < radio->vaps.num_vaps; j++) {
        //Get the corresponding vap
        vap = &vap_map->vap_array[j];
        if (vap->vap_mode == wifi_vap_mode_ap) {
            vap_info_row = proto->get_bss_info_with_mac(proto->data_model, vap->u.bss_info.bssid);
        } else if (vap->vap_mode == wifi_vap_mode_sta) {
            vap_info_row = proto->get_bss_info_with_mac(proto->data_model, vap->u.sta_info.bssid);
        } else {
            wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: unhandled vap_mode:%d\n",
                __func__, __LINE__, vap->vap_mode);
            vap_info_row = NULL;
        }
        if (vap_info_row == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: em_vap_info is NULL\n", __func__, __LINE__);
            continue;
        }

        if (is_vap_private(wifi_prop, vap->vap_index) == TRUE) {
            if (translate_em_bss_to_private_vap_info(vap,  vap_info_row) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  private vap failed %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }
        } else  if (is_vap_xhs(wifi_prop, vap->vap_index) == TRUE) {
            if (translate_em_bss_to_xhs_vap_info(vap, vap_info_row) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  iot vap  failed  %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }
        } else  if (is_vap_lnf_psk(wifi_prop, vap->vap_index) == TRUE) {
            if (translate_em_bss_to_lnf_psk_vap_info(vap,  vap_info_row) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to lnf psk vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }
        } else  if (is_vap_lnf_radius(wifi_prop, vap->vap_index) == TRUE) {
            if (translate_em_bss_to_lnf_radius_vap_info(vap, vap_info_row) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  lnf radius vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }
        } else  if (is_vap_mesh_backhaul(wifi_prop, vap->vap_index) == TRUE) {
            if (translate_em_bss_to_mesh_backhaul_vap_info(vap, vap_info_row) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  backhaul vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }
        } else  if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
            if (translate_em_bss_to_mesh_sta_info(vap, vap_info_row) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  mesh sta vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }
#ifdef UWM_CTRL_WPS_SUPPORT
        } else if (is_vap_onboarding(wifi_prop, vap->vap_index) == TRUE) {
            // Controller never pushes credentials for onboarding VAPs (AP.5/AP.6), skip them
            wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Dedicated onboarding: skipping onboarding VAP %s (idx %d) in EM translate\n",
                __func__, __LINE__, vap->vap_name, vap->vap_index);
            continue;
#endif /* UWM_CTRL_WPS_SUPPORT */
        } else {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unknown vap type %d\n", __func__, __LINE__, vap->vap_index);
            return webconfig_error_translate_from_easymesh;
        }

        if (radio_config != NULL) {
            for(k = 0; k < radio_config->noofbssconfig; k++) {
                convert_vap_name_to_hault_type(&haultype, (char *)vap->vap_name);
                if (radio_config->haultype[k] == haultype) {
                    wifi_util_info_print(WIFI_WEBCONFIG,
                        "%s:%d: vap_mode:%d ssid=%s sec_mode=%d\n", __func__, __LINE__,
                        vap->vap_mode, radio_config->ssid[k], radio_config->authtype[k]);
                    if (vap->vap_mode == wifi_vap_mode_ap) {
                        vap->u.bss_info.security.mode = translate_auth_type_from_easymesh(radio_config->authtype[k]);
                        snprintf(vap->u.bss_info.ssid, sizeof(vap->u.bss_info.ssid), "%s", radio_config->ssid[k]);
                        update_security_from_easymesh(&vap->u.bss_info.security, radio_config->password[k]);
                        vap->u.bss_info.enabled = radio_config->enable[k];
                    } else if (vap->vap_mode == wifi_vap_mode_sta) {
                        vap->u.sta_info.security.mode = translate_auth_type_from_easymesh(radio_config->authtype[k]);
                        snprintf(vap->u.sta_info.ssid, sizeof(vap->u.sta_info.ssid), "%s", radio_config->ssid[k]);
                        update_security_from_easymesh(&vap->u.sta_info.security, radio_config->password[k]);
                        vap->u.sta_info.enabled = radio_config->enable[k];
                    } else {
                        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: unhandled vap_mode:%d\n",
                            __func__, __LINE__, vap->vap_mode);
                    }
                }
            }
        }

        if (vap->vap_mode == wifi_vap_mode_ap) {
            ret = update_vap_with_ap_mld_info(vap, proto, radio_iface_map);
            if (ret == webconfig_error_none) {
                wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: Updated VAP %s with AP MLD info\n",
                    __func__, __LINE__, vap->vap_name);
            }
        } else if (vap->vap_mode == wifi_vap_mode_sta) {
            wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: vap_mode:%d\n", __func__, __LINE__,
                vap->vap_mode);
            // ToDo : Update vap structure based on sta_mld_info
            // em_sta_mld_info_t *sta_mld_info = proto->get_sta_mld_info(proto->data_model,
            // vap->u.sta_info.bssid);
        }
    }

    return webconfig_error_none;
}

#ifdef EM_APP
//translating onewifi channel stas to easymesh channel stats info structure
webconfig_error_t translate_channel_stats_to_easymesh_channel_info(webconfig_subdoc_data_t *data)
{
    channel_scan_response_t *channel_st;
    webconfig_external_easymesh_t *proto;
    int j, count = 0;

    webconfig_subdoc_decoded_data_t *params = &data->u.decoded;
    if (params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: decoded_params is NULL\n", __func__,
            __LINE__);
        return webconfig_error_decode;
    }

    channel_st = (channel_scan_response_t *)params->collect_stats.stats;
    if (channel_st == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d Dev Stats is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)params->external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: external proto is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_to_easymesh;
    }

    for (unsigned i = 0; i < channel_st->num_results; i++) {

        em_scan_result_t em_scan_result;
        channel_scan_result_t *src = &channel_st->results[i];

        em_scan_result.id.op_class = src->operating_class;
        em_scan_result.id.channel = src->channel;
        memset(em_scan_result.id.net_id, 0, sizeof(em_scan_result.id.net_id));
        memset(em_scan_result.id.dev_mac, 0, sizeof(em_scan_result.id.dev_mac));
        memcpy(em_scan_result.id.scanner_mac, channel_st->ruid, sizeof(mac_address_t));

        em_scan_result.scan_status = src->scan_status;
        snprintf(em_scan_result.timestamp, sizeof(em_scan_result.timestamp), "%s", src->time_stamp);
        em_scan_result.util = src->utilization;
        em_scan_result.noise = src->noise;
        em_scan_result.num_neighbors = src->num_neighbors;
        em_scan_result.aggr_scan_duration = src->aggregate_scan_duration;
        em_scan_result.scan_type = src->scan_type;

        for (j = 0; j < src->num_neighbors && j < EM_MAX_NEIGHBORS; j++) {
            neighbor_bss_t *src_neighbor = &src->neighbors[j];
            em_neighbor_t *dst_neighbor = &em_scan_result.neighbor[j];

            memcpy(dst_neighbor->bssid, src_neighbor->bssid, sizeof(bssid_t));
            snprintf(dst_neighbor->ssid, sizeof(dst_neighbor->ssid), "%s", src_neighbor->ssid);
            dst_neighbor->signal_strength = (signed char)src_neighbor->signal_strength;
            if (strncmp(src_neighbor->channel_bandwidth, "20", strlen("20")) == 0) {
                dst_neighbor->bandwidth = WIFI_CHANNELBANDWIDTH_20MHZ;
            } else if (strncmp(src_neighbor->channel_bandwidth, "40", strlen("40")) == 0) {
                dst_neighbor->bandwidth = WIFI_CHANNELBANDWIDTH_40MHZ;
            } else if (strncmp(src_neighbor->channel_bandwidth, "80", strlen("80")) == 0) {
                dst_neighbor->bandwidth = WIFI_CHANNELBANDWIDTH_40MHZ;
            } else if (strncmp(src_neighbor->channel_bandwidth, "160", strlen("160")) == 0) {
                dst_neighbor->bandwidth = WIFI_CHANNELBANDWIDTH_160MHZ;
            } else if (strncmp(src_neighbor->channel_bandwidth, "320", strlen("320")) == 0) {
                dst_neighbor->bandwidth = WIFI_CHANNELBANDWIDTH_320MHZ;
            }
            dst_neighbor->bss_color = src_neighbor->bss_color;
            dst_neighbor->bss_load_element_present = src_neighbor->bss_load_element_present; 
            /*
             * Copy BSS Load fields only if present,
             * otherwise keep them zero
             */
            if (src_neighbor->bss_load_element_present) {
                dst_neighbor->channel_util = src_neighbor->channel_utilization;
                dst_neighbor->sta_count = (unsigned short)src_neighbor->station_count;
            } else {
                dst_neighbor->channel_util = 0;
                dst_neighbor->sta_count = 0;
            }
        }
        count++;
        proto->put_scan_results(proto->data_model, &em_scan_result);
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: No of scan results : %d \n", __func__, __LINE__,
        count);

    return webconfig_error_none;
}
#endif

// translate_from_easymesh_bssinfo_to_vap_object() converts data elements of wifi_vap_info_t to em_bss_info_t of  easymesh
webconfig_error_t translate_from_easymesh_bssinfo_to_vap_object(webconfig_subdoc_data_t *data,char *vap_name)
{
    em_bss_info_t     *vap_info_row;
    wifi_vap_info_map_t *vap_map;
    webconfig_external_easymesh_t *proto;
    webconfig_subdoc_decoded_data_t *decoded_params;
    wifi_vap_info_t *vap;
    unsigned int i = 0,j = 0, k = 0, count = 0, radio_index = 0;
    rdk_wifi_radio_t *radio;
    decoded_params = &data->u.decoded;
    radio_interface_mapping_t *radio_iface_map;
    m2ctrl_radioconfig *radio_config;
    em_haul_type_t haultype;

    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    radio_config = proto->m2ctrl_radioconfig;
    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    //Get the number of radios
    for (i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        radio_index = convert_radio_name_to_radio_index(decoded_params->radios[i].name);
        radio_iface_map = NULL;
        for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }
        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
                __func__, __LINE__, radio_index);
            return webconfig_error_translate_from_easymesh;
        }
        vap_map = &radio->vaps.vap_map;
        for (j = 0; j < radio->vaps.num_vaps; j++) {
            //Get the corresponding vap
            vap = &vap_map->vap_array[j];
            vap_info_row = proto->get_bss_info(proto->data_model, count);
            if (vap_info_row == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: vap_info_row is NULL\n", __func__, __LINE__);
                continue;
            }
            count++;
            proto->set_num_bss(proto->data_model, count);
            wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: vap->vap_name:%s \r\n", __func__, __LINE__, vap->vap_name);
            if (is_vap_hotspot(wifi_prop,vap->vap_index) == true) {
                continue;
            }
            if (strstr(vap->vap_name,vap_name) == false) {
                continue;
            }

            if (is_vap_private(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_private_vap_info(vap,  vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  private vap failed %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_xhs(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_xhs_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  iot vap  failed  %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_lnf_psk(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_lnf_psk_vap_info(vap,  vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to lnf psk vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_lnf_radius(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_lnf_radius_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  lnf radius vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_mesh_backhaul(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_mesh_backhaul_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  backhaul vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_mesh_sta_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation from EM to  mesh sta vap  failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
#ifdef UWM_CTRL_WPS_SUPPORT
            } else if (is_vap_onboarding(wifi_prop, vap->vap_index) == TRUE) {
                // Controller never pushes credentials for onboarding VAPs (AP.5/AP.6), skip them
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Dedicated onboarding: skipping onboarding VAP %s (idx %d) in EM translate\n",
                    __func__, __LINE__, vap->vap_name, vap->vap_index);
                continue;
#endif /* UWM_CTRL_WPS_SUPPORT */
            } else {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unknown vap type %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }


            if (radio_config != NULL) {
                for(k = 0; k < radio_config->noofbssconfig; k++) {
                    convert_vap_name_to_hault_type(&haultype, (char *)vap->vap_name );
                    if (radio_config->haultype[k] == haultype) {
                        wifi_util_info_print(WIFI_WEBCONFIG,
                            "%s:%d: vap_mode:%d ssid=%s sec_mode=%d\n", __func__, __LINE__,
                            vap->vap_mode, radio_config->ssid[k], radio_config->authtype[k]);
                        if (vap->vap_mode == wifi_vap_mode_ap) {
                            vap->u.bss_info.security.mode = radio_config->authtype[k];
                            if(vap->u.bss_info.security.mode == wifi_security_mode_wpa3_transition) {
                                vap->u.bss_info.security.mfp = wifi_mfp_cfg_optional;
                            }
                            snprintf(vap->u.bss_info.ssid, sizeof(vap->u.bss_info.ssid), "%s", radio_config->ssid[k]);
                            snprintf(vap->u.bss_info.security.u.key.key,
                                sizeof(vap->u.bss_info.security.u.key.key), "%s", radio_config->password[k]);
                            vap->u.bss_info.enabled = radio_config->enable[k];
                        } else if (vap->vap_mode == wifi_vap_mode_sta) {
                            vap->u.sta_info.security.mode = radio_config->authtype[k];
                            if(vap->u.sta_info.security.mode == wifi_security_mode_wpa3_transition) {
                                vap->u.sta_info.security.mfp = wifi_mfp_cfg_optional;
                            }
                            snprintf(vap->u.sta_info.ssid, sizeof(vap->u.sta_info.ssid), "%s", radio_config->ssid[k]);
                            snprintf(vap->u.sta_info.security.u.key.key,
                                sizeof(vap->u.sta_info.security.u.key.key), "%s", radio_config->password[k]);
                            vap->u.sta_info.enabled = radio_config->enable[k];
                        } else {
                            wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: unhandled vap_mode:%d\n",
                                __func__, __LINE__, vap->vap_mode);
                        }
                    }
                }
            }
    
        }
    }
    return webconfig_error_none;
}

//translate_radio_object_from_easymesh_to_radio() converts data elements of  easymesh to Onewifi
webconfig_error_t translate_radio_object_from_easymesh_to_radio(webconfig_subdoc_data_t *data)
{
    webconfig_subdoc_decoded_data_t *decoded_params;
    wifi_radio_operationParam_t  *oper_param;
    webconfig_external_easymesh_t *proto;
    unsigned int i,j,radio_index, freq_band = 0, per_radio_subdoc = 0;
    em_op_class_info_t *em_op_class_info;
    radio_interface_mapping_t *radio_iface_map;
    unsigned int num;
    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    mac_address_t ruid;
    decoded_params = &data->u.decoded;

    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if (proto->get_op_class_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_op_class_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", 
            __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    if (data->type == webconfig_subdoc_type_radio_24G) {
        freq_band = WIFI_FREQUENCY_2_4_BAND;
        per_radio_subdoc++;
    } else if (data->type == webconfig_subdoc_type_radio_5G) {
        freq_band = WIFI_FREQUENCY_5_BAND;
        per_radio_subdoc++;
    } else if (data->type == webconfig_subdoc_type_radio_6G) {
        freq_band = WIFI_FREQUENCY_6_BAND;
        per_radio_subdoc++;
    }

    for (i = 0; i < decoded_params->num_radios; i++) {
        oper_param = &decoded_params->radios[i].oper;
        if ((per_radio_subdoc > 0) && (oper_param->band != freq_band)) {
            continue;
        }
        num = proto->get_num_op_class(proto->data_model);
        radio_index = convert_radio_name_to_radio_index(decoded_params->radios[i].name);
        radio_iface_map = NULL;
        for (unsigned int k = 0; k < (sizeof(wifi_prop->radio_interface_map)/sizeof(radio_interface_mapping_t)); k++) {
            if (wifi_prop->radio_interface_map[k].radio_index == radio_index) {
                radio_iface_map = &(wifi_prop->radio_interface_map[k]);
                break;
            }
        }
        if (radio_iface_map == NULL) {
            wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unable to find the radio map entry for radio_index:%d\n",
                __func__, __LINE__, radio_index);
            return webconfig_error_translate_from_easymesh;
        }
        mac_address_from_name(radio_iface_map->interface_name, ruid);
        for (j = 0; j < num; j++) {
            em_op_class_info = proto->get_op_class_info(proto->data_model, j);
            if ((em_op_class_info != NULL) && (em_op_class_info->id.type == 1) &&
                (memcmp(&ruid, &em_op_class_info->id.ruid, sizeof(mac_address_t)) == 0)) {
                oper_param->operatingClass = em_op_class_info->op_class;
                oper_param->channel = em_op_class_info->channel;
            }
        }
    }
    return webconfig_error_none;
}
//translate_device_object_from_easymesh_to_dml() converts data elements of em_device_info_t of  easymesh to Onewifi
webconfig_error_t   translate_device_object_from_easymesh_to_dml(webconfig_subdoc_data_t *data)
{
    em_device_info_t  *device_info;
    em_network_info_t *network_info;

    webconfig_external_easymesh_t *proto;
    rdk_wifi_radio_t *radio;
    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    webconfig_subdoc_decoded_data_t *decoded_params;
    decoded_params = &data->u.decoded;
    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if (proto->get_device_info(proto->data_model) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_device_info is NULL\n");
    } else {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_device_info is not NULL\n");
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Value of get_device_info: %p\n", (void *)proto->get_device_info(proto->data_model));
    }

    device_info = proto->get_device_info(proto->data_model);
    if (device_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: device_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }
    network_info = proto->get_network_info(proto->data_model);
    if (network_info == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d:network_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    snprintf(wifi_prop->software_version, sizeof(wifi_prop->software_version), "%s", device_info->software_ver);
    snprintf(wifi_prop->manufacturerModel, sizeof(wifi_prop->manufacturerModel), "%s", device_info->manufacturer_model);
    snprintf(wifi_prop->manufacturer, sizeof(wifi_prop->manufacturer), "%s", device_info->manufacturer);
    snprintf(wifi_prop->serialNo, sizeof(wifi_prop->serialNo), "%s", device_info->serial_number);
    for (unsigned int i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];
        radio->oper.DfsEnabled =  device_info->dfs_enable;
    }

    // Fill the CMMac from network_info structure
    memcpy(wifi_prop->cm_mac, network_info->ctrl_id.mac,sizeof(mac_address_t));

    return webconfig_error_none;
}

//translate_radio_object_from_easymesh_to_dml() converts data elements of em_radio_list_t of  easymesh to Onewifi
webconfig_error_t   translate_radio_object_from_easymesh_to_dml(webconfig_subdoc_data_t *data)
{
    return webconfig_error_none;
}

//translate_vap_object_from_easymesh_to_dml() converts data elements of em_bss_info_t of  easymesh to Onewifi
webconfig_error_t   translate_vap_object_from_easymesh_to_dml(webconfig_subdoc_data_t *data)
{
    em_bss_info_t *em_vap_info = NULL;
    em_bss_info_t     *vap_info_row;
    wifi_vap_info_map_t *vap_map;
    webconfig_external_easymesh_t *proto;
    webconfig_subdoc_decoded_data_t *decoded_params;
    unsigned int count = 0;
    wifi_vap_info_t *vap;
    unsigned int i = 0,j = 0;
    rdk_wifi_radio_t *radio;
    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: decoded_params is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: external_protos is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if (proto->get_radio_info(proto->data_model, 0) == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: get_radio_info is NULL\n", __func__, __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    if ((decoded_params->num_radios < MIN_NUM_RADIOS) || (decoded_params->num_radios > MAX_NUM_RADIOS )){
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios : %x\n", __func__, __LINE__, decoded_params->num_radios);
        return webconfig_error_invalid_subdoc;
    }

    wifi_platform_property_t *wifi_prop = &data->u.decoded.hal_cap.wifi_prop;
    //Get the number of radios
    for (i = 0; i < decoded_params->num_radios; i++) {
        radio = &decoded_params->radios[i];

        vap_map = &radio->vaps.vap_map;
        count = 0;
        for (j = 0; j < radio->vaps.num_vaps; j++) {
            //Get the corresponding vap
            vap = &vap_map->vap_array[j];

            em_vap_info = proto->get_bss_info(proto->data_model, j);
            wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: vap->vap_name:%s \r\n", __func__, __LINE__, vap->vap_name);
            if (is_vap_hotspot(wifi_prop,vap->vap_index) == true) {
                continue;
            }

            if (em_vap_info == NULL) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: em_vap_info is NULL\n", __func__,
                    __LINE__);
                return webconfig_error_translate_from_easymesh;
            }

            // please move this code to specific vap function like ovsdb_translator
            vap_info_row =  (em_bss_info_t *)(em_vap_info + count);
            count++;
            if (is_vap_private(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_private_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of private vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_xhs(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_xhs_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of iot vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_lnf_psk(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_lnf_psk_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf psk vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_lnf_radius(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_lnf_radius_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of lnf radius vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_mesh_backhaul(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_mesh_backhaul_vap_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of backhaul vap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
            } else  if (is_vap_mesh_sta(wifi_prop, vap->vap_index) == TRUE) {
                if (translate_em_bss_to_mesh_sta_info(vap, vap_info_row) != webconfig_error_none) {
                    wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Translation of mesh_stavap to EM failed for %d\n", __func__, __LINE__, vap->vap_index);
                    return webconfig_error_translate_from_easymesh;
                }
#ifdef UWM_CTRL_WPS_SUPPORT
            } else if (is_vap_onboarding(wifi_prop, vap->vap_index) == TRUE) {
                // Controller never pushes credentials for onboarding VAPs (AP.5/AP.6), skip them
                wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Dedicated onboarding: skipping onboarding VAP %s (idx %d) in EM->vap translate\n",
                    __func__, __LINE__, vap->vap_name, vap->vap_index);
                continue;
#endif /* UWM_CTRL_WPS_SUPPORT */
            } else {
                wifi_util_error_print(WIFI_WEBCONFIG,"%s:%d: Unknown vap type %d\n", __func__, __LINE__, vap->vap_index);
                return webconfig_error_translate_from_easymesh;
            }
        }
    }
    return webconfig_error_none;
}

#ifdef EM_APP
// translate_policy_cfg_object_from_easymesh_to_em_cfg() converts data elements of
// em_policy_cfg_params_t of easymesh to Onewifi
webconfig_error_t translate_policy_cfg_object_from_easymesh_to_em_cfg(webconfig_subdoc_data_t *data)
{
    em_policy_cfg_params_t *em_policy_cfg;
    em_config_t *policy_cfg;
    webconfig_subdoc_decoded_data_t *decoded_params;
    webconfig_external_easymesh_t *proto;

    decoded_params = &data->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: decoded_params is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    proto = (webconfig_external_easymesh_t *)data->u.decoded.external_protos;
    if (proto == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: external_protos is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    em_policy_cfg = proto->policy_config;
    if (em_policy_cfg == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d:rcvd policy cfg is NULL\n", __func__,
            __LINE__);
        return webconfig_error_translate_from_easymesh;
    }

    policy_cfg = &decoded_params->em_config;

    //link stats alarm policy
    snprintf(policy_cfg->alarm_report_policy.collection_start_time,
        sizeof(policy_cfg->alarm_report_policy.collection_start_time), "%s",
        em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.collection_start_time);
    policy_cfg->alarm_report_policy.reporting_interval =
        em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.reporting_interval;
    policy_cfg->alarm_report_policy.link_quality_threshold =
        em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.link_quality_threshold;

    wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.collection_start_time is %s\n", __func__,
            __LINE__, em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.collection_start_time);
    wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.reporting_interval is %d\n", __func__,
            __LINE__, em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.reporting_interval);
    wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.link_quality_threshold is %0.2f\n", __func__,
            __LINE__, em_policy_cfg->vendor_policy.link_stats_alarm_policy_cfg.link_quality_threshold);

    // ap metric policy
    policy_cfg->ap_metric_policy.interval = em_policy_cfg->metrics_policy.interval;
    snprintf(policy_cfg->ap_metric_policy.managed_client_marker,
        sizeof(policy_cfg->ap_metric_policy.managed_client_marker), "%s",
        em_policy_cfg->vendor_policy.managed_client_marker);

    // local steering policy
    policy_cfg->local_steering_dslw_policy.sta_count =
        em_policy_cfg->steering_policy.local_steer_policy.num_sta;
    for (int i = 0; i < policy_cfg->local_steering_dslw_policy.sta_count; i++) {
        memcpy(policy_cfg->local_steering_dslw_policy.disallowed_sta[i],
            em_policy_cfg->steering_policy.local_steer_policy.sta_mac[i], sizeof(mac_addr_t));
    }

    // btm steering policy
    policy_cfg->btm_steering_dslw_policy.sta_count =
        em_policy_cfg->steering_policy.btm_steer_policy.num_sta;
    for (int i = 0; i < policy_cfg->btm_steering_dslw_policy.sta_count; i++) {
        memcpy(policy_cfg->btm_steering_dslw_policy.disallowed_sta[i],
            em_policy_cfg->steering_policy.btm_steer_policy.sta_mac[i], sizeof(mac_addr_t));
    }

    // backhaul bss config policy
    static const unsigned char null_bssid[sizeof(bssid_t)] = {0};
    policy_cfg->num_backhaul_bss_config = 0;
    for (unsigned int i = 0; i < em_policy_cfg->num_bh_bss_cfg && i < EM_MAX_BACKHAUL_BSS_POLICY; i++) {
        if (memcmp(em_policy_cfg->bh_bss_cfg_policy[i].bssid, null_bssid, sizeof(bssid_t)) == 0) {
            continue;
        }
        memcpy(policy_cfg->backhaul_bss_config_policy[policy_cfg->num_backhaul_bss_config].bssid,
            em_policy_cfg->bh_bss_cfg_policy[i].bssid, sizeof(bssid_t));
        policy_cfg->backhaul_bss_config_policy[policy_cfg->num_backhaul_bss_config].profile_1_bsta_disallowed =
            em_policy_cfg->bh_bss_cfg_policy[i].p1_bsta_disallowed;
        policy_cfg->backhaul_bss_config_policy[policy_cfg->num_backhaul_bss_config].profile_2_bsta_disallowed =
            em_policy_cfg->bh_bss_cfg_policy[i].p2_bsta_disallowed;
        policy_cfg->num_backhaul_bss_config++;
    }

    // default 802.1Q settings policy
    policy_cfg->default_8021q_policy.primary_vid = em_policy_cfg->def_8021q_settings.primary_vlan_id;
    policy_cfg->default_8021q_policy.default_pcp = em_policy_cfg->def_8021q_settings.default_pcp;

    // channel scan reporting policy
    policy_cfg->channel_scan_reporting_policy.report_independent_channel_scan =
        em_policy_cfg->channel_scan_policy.rprt_ind_ch_scan;

    // radio metrics policy
    policy_cfg->radio_metrics_policies.radio_count = em_policy_cfg->metrics_policy.radios_num;
    for (int i = 0; i < policy_cfg->radio_metrics_policies.radio_count; i++) {
        memcpy(policy_cfg->radio_metrics_policies.radio_metrics_policy[i].ruid,
            em_policy_cfg->metrics_policy.radios[i].ruid, sizeof(mac_addr_t));
        policy_cfg->radio_metrics_policies.radio_metrics_policy[i].sta_rcpi_threshold =
            em_policy_cfg->metrics_policy.radios[i].rcpi_thres;
        policy_cfg->radio_metrics_policies.radio_metrics_policy[i].sta_rcpi_hysteresis =
            em_policy_cfg->metrics_policy.radios[i].rcpi_hysteresis;
        policy_cfg->radio_metrics_policies.radio_metrics_policy[i].ap_util_threshold =
            em_policy_cfg->metrics_policy.radios[i].util_thres;
        policy_cfg->radio_metrics_policies.radio_metrics_policy[i].link_metrics =
            (em_policy_cfg->metrics_policy.radios[i].sta_policy >> 6) & 1;
        policy_cfg->radio_metrics_policies.radio_metrics_policy[i].traffic_stats =
            (em_policy_cfg->metrics_policy.radios[i].sta_policy >> 7) & 1;
        policy_cfg->radio_metrics_policies.radio_metrics_policy[i].sta_status =
            (em_policy_cfg->metrics_policy.radios[i].sta_policy >> 5) & 1;
    }

    // radio steering parameters
    if (em_policy_cfg->steering_policy.radio_num > EM_MAX_RADIO_POLICY) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Invalid number of radios in steering policy: %d\n", __func__, __LINE__, em_policy_cfg->steering_policy.radio_num);
        return webconfig_error_invalid_subdoc;
    }
    policy_cfg->radio_steering_policies.radio_count = em_policy_cfg->steering_policy.radio_num;
    for (int i = 0; i < policy_cfg->radio_steering_policies.radio_count && i < EM_MAX_RADIO_POLICY; i++) {
        memcpy(policy_cfg->radio_steering_policies.radio_steering_policy[i].ruid,
            em_policy_cfg->steering_policy.radio_steer_policy[i].ruid, sizeof(mac_addr_t));
        policy_cfg->radio_steering_policies.radio_steering_policy[i].policy =
            em_policy_cfg->steering_policy.radio_steer_policy[i].steering_policy;
        policy_cfg->radio_steering_policies.radio_steering_policy[i].util_threshold =
            em_policy_cfg->steering_policy.radio_steer_policy[i].channel_util_thresh;
        policy_cfg->radio_steering_policies.radio_steering_policy[i].rcpi_threshold =
            em_policy_cfg->steering_policy.radio_steer_policy[i].rssi_steering_thresh;
    }

    // unsuccessful association policy
    policy_cfg->unsuccess_assoc_policy.report_unassoc_sta =
        em_policy_cfg->unsuccessful_assoc_policy.rprt_flag;
    policy_cfg->unsuccess_assoc_policy.max_reporting_rate =
        em_policy_cfg->unsuccessful_assoc_policy.max_rprt_rate;

    // QoS management policy
    policy_cfg->num_qos_mgt = 0;
    for (unsigned int qi = 0; qi < em_policy_cfg->num_qos_mgmt && qi < EM_MAX_QOS_POLICY; qi++) {
        policy_cfg->qos_mgt_policy[qi].num_mscs = em_policy_cfg->qos_mgmt_policy[qi].mscs_disallowed_num;
        for (int i = 0; i < policy_cfg->qos_mgt_policy[qi].num_mscs && i < EM_MAX_QOS_MAC; i++) {
            memcpy(policy_cfg->qos_mgt_policy[qi].mscs_mac[i],
                em_policy_cfg->qos_mgmt_policy[qi].mac_addr_mscs_disallowed[i].sta_mac_addr,
                sizeof(mac_addr_t));
        }
        policy_cfg->qos_mgt_policy[qi].num_scs = em_policy_cfg->qos_mgmt_policy[qi].scs_disallowed_num;
        for (int i = 0; i < policy_cfg->qos_mgt_policy[qi].num_scs && i < EM_MAX_QOS_MAC; i++) {
            memcpy(policy_cfg->qos_mgt_policy[qi].scs_mac[i],
                em_policy_cfg->qos_mgmt_policy[qi].mac_addr_scs_disallowed[i].sta_mac_addr,
                sizeof(mac_addr_t));
        }
        policy_cfg->num_qos_mgt++;
    }

    return webconfig_error_none;
}
#endif

// translate_to_easymesh_tables() is translations of OneWifi structures to Easymesh structures based on type
webconfig_error_t  translate_to_easymesh_tables(webconfig_subdoc_type_t type, webconfig_subdoc_data_t *data)
{
    if (data == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Input data is NULL\n", __func__, __LINE__);
        return webconfig_error_invalid_subdoc;
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: subdoc_type:%d\n", __func__, __LINE__, type);
    switch (type) {
        case webconfig_subdoc_type_private:
            if (translate_vap_object_to_easymesh_bss_info(data, "private_ssid") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_private vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_home:
            if (translate_vap_object_to_easymesh_bss_info(data, "iot_ssid") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_home vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_lnf:
            if (translate_vap_object_to_easymesh_bss_info(data, "lnf_") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_lnf vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_mesh_backhaul:
            if (translate_vap_object_to_easymesh_bss_info(data, "mesh_backhaul") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_mesh_backhaul vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_mesh_backhaul_sta:
        case webconfig_subdoc_type_mesh_sta:
            if (translate_vap_object_to_easymesh_bss_info(data, "mesh_sta") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_mesh_sta vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_dml:
            if (translate_device_object_to_easymesh_for_dml(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_dml radio state translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            if (translate_radio_object_to_easymesh_for_dml(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_dml radio_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }

            if (translate_vap_object_to_easymesh_for_dml(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_dml vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_assocdev_stats:
            if (translate_sta_object_to_easymesh_for_assocdev_stats(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_assocdev_stats assoc_dev translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break; 

        case webconfig_subdoc_type_associated_clients:
            if (translate_associated_clients_to_easymesh_sta_info(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_associated_clients translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_radio:
        case webconfig_subdoc_type_radio_24G:
        case webconfig_subdoc_type_radio_5G:
        case webconfig_subdoc_type_radio_6G:
            if (translate_radio_object_to_easymesh_for_radio(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,
                    "%s:%d: webconfig_subdoc_type_dml radio_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

          //TO-DO
   /*     case webconfig_subdoc_type_radiodiag_stats:
            if (translate_radiodiag_stats_to_easymesh(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_radiodiag_stats translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break; */

        case webconfig_subdoc_type_vap_24G:
            if (translate_per_radio_vap_object_to_easymesh_bss_info(data, WIFI_FREQUENCY_2_4_BAND) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, 
                    "%s:%d: webconfig_subdoc_type_private vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;
        case webconfig_subdoc_type_vap_5G:
            if (translate_per_radio_vap_object_to_easymesh_bss_info(data, WIFI_FREQUENCY_5_BAND) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, 
                    "%s:%d: webconfig_subdoc_type_private vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;
        case webconfig_subdoc_type_vap_6G:
            if (translate_per_radio_vap_object_to_easymesh_bss_info(data, WIFI_FREQUENCY_6_BAND) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, 
                    "%s:%d: webconfig_subdoc_type_private vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;
#ifdef EM_APP
        case webconfig_subdoc_type_em_channel_stats:
            if (translate_channel_stats_to_easymesh_channel_info(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,
                    "%s:%d: webconfig_subdoc_type_em_channel_stats translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;

        case webconfig_subdoc_type_beacon_report:
            if (translate_beacon_report_object_to_easymesh_sta_info(data) !=
                webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,
                    "%s:%d: webconfig_subdoc_type_private vap_object translation to easymesh "
                    "failed\n",
                    __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;
            
        case webconfig_subdoc_type_em_sta_link_metrics:
            if(translate_sta_link_metrics_object_to_easy_mesh_sta_info(data) != webconfig_error_none){
                wifi_util_error_print(WIFI_WEBCONFIG, 
                    "%s:%d: webconfig_subdoc_type_em_sta_link_metrics translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;
        case webconfig_subdoc_type_em_ap_metrics_report:
            if(translate_ap_metrics_report_to_easy_mesh_bss_info(data) != webconfig_error_none){
                wifi_util_error_print(WIFI_WEBCONFIG, 
                    "%s:%d: webconfig_subdoc_type_em_ap_metrics_report translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_to_easymesh;
            }
            break;
#endif

        default:
            break;
    }
    return webconfig_error_none;
}

// translate_from_easymesh_tables() is translations of Easymesh structures to Onewifi structures based on type
webconfig_error_t   translate_from_easymesh_tables(webconfig_subdoc_type_t type, webconfig_subdoc_data_t *data)
{
    if (data == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Input data is NULL\n", __func__, __LINE__);
        return webconfig_error_invalid_subdoc;
    }

    wifi_util_dbg_print(WIFI_WEBCONFIG, "%s:%d: subdoc_type:%d\n", __func__, __LINE__, type);
    switch (type) {
        case webconfig_subdoc_type_private:
            if (translate_from_easymesh_bssinfo_to_vap_object(data, "private_ssid") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_private vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;

        case webconfig_subdoc_type_home:
            if (translate_from_easymesh_bssinfo_to_vap_object(data, "iot_ssid") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_home vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;

        case webconfig_subdoc_type_lnf:
            if (translate_from_easymesh_bssinfo_to_vap_object(data, "lnf_") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_lnf vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;

        case webconfig_subdoc_type_mesh_backhaul:
            if (translate_from_easymesh_bssinfo_to_vap_object(data, "mesh_backhaul") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_mesh_backhaul vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;
        
        case webconfig_subdoc_type_mesh_backhaul_sta:
        case webconfig_subdoc_type_mesh_sta:
            if (translate_from_easymesh_bssinfo_to_vap_object(data, "mesh_sta") != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_mesh_sta vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;

        case webconfig_subdoc_type_dml:
            if (translate_device_object_from_easymesh_to_dml(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_dml translation from easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            if (translate_radio_object_from_easymesh_to_dml(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_dml translation from easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }

            if (translate_vap_object_from_easymesh_to_dml(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: webconfig_subdoc_type_dml translation from easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;

        case webconfig_subdoc_type_radio:
        case webconfig_subdoc_type_radio_24G:
        case webconfig_subdoc_type_radio_5G:
        case webconfig_subdoc_type_radio_6G:
            if (translate_radio_object_from_easymesh_to_radio(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, 
                    "%s:%d: webconfig_subdoc_type_radio translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;

        case webconfig_subdoc_type_vap_24G:
        case webconfig_subdoc_type_vap_5G:
        case webconfig_subdoc_type_vap_6G:
            if (translate_from_easymesh_bssinfo_to_vap_per_radio(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG, 
                    "%s:%d: webconfig_subdoc_type_private vap_object translation to easymesh failed\n", __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;

#ifdef EM_APP
        case webconfig_subdoc_type_em_config:
            if (translate_policy_cfg_object_from_easymesh_to_em_cfg(data) != webconfig_error_none) {
                wifi_util_error_print(WIFI_WEBCONFIG,
                    "%s:%d: webconfig_subdoc_type_em_config policy_cfg object translation from "
                    "easymesh failed\n",
                    __func__, __LINE__);
                return webconfig_error_translate_from_easymesh;
            }
            break;
#endif

        default:
            break;
    }
    return webconfig_error_none;
}

void webconfig_proto_easymesh_init(webconfig_external_easymesh_t *proto, void *data_model, void *m2ctrl_radioconfig, void *policy_config,
        ext_proto_get_num_radio_t get_num_radios, ext_proto_set_num_radio_t set_num_radios,
        ext_proto_get_num_op_class_t get_num_op_class, ext_proto_set_num_op_class_t set_num_op_class,
        ext_proto_get_num_bss_t get_num_bss, ext_proto_set_num_bss_t set_num_bss,
        ext_proto_em_get_device_info_t get_dev, ext_proto_em_get_network_info_t get_net,
        ext_proto_em_get_radio_info_t get_radio, ext_proto_em_get_ieee_1905_security_info_t get_sec,
        ext_proto_em_get_bss_info_t get_bss, ext_proto_em_get_op_class_info_t get_op_class,
        ext_proto_get_first_sta_info_t get_first_sta, ext_proto_get_next_sta_info_t get_next_sta,
        ext_proto_get_sta_info_t get_sta, ext_proto_put_sta_info_t put_sta, ext_proto_em_get_bss_info_with_mac_t get_bss_with_mac,
        ext_proto_put_scan_results_t put_scan_res, ext_proto_update_ap_mld_info_t update_ap_mld,
        ext_proto_update_bsta_mld_info_t update_bsta_mld, ext_proto_update_assoc_sta_mld_info_t update_assoc_sta_mld,
        ext_proto_get_ap_mld_frm_haul_type_t get_ap_mld_frm_haul_type, ext_proto_get_radio_cap_t get_radio_cap)
{
    proto->data_model = data_model;
    proto->m2ctrl_radioconfig = m2ctrl_radioconfig;
	proto->policy_config = policy_config;
    proto->get_num_radio = get_num_radios;
    proto->set_num_radio = set_num_radios;
    proto->get_num_op_class = get_num_op_class;
    proto->set_num_op_class = set_num_op_class;
    proto->get_num_bss = get_num_bss;
    proto->set_num_bss = set_num_bss;
    proto->get_device_info = get_dev;
    proto->get_network_info = get_net;
    proto->get_radio_info = get_radio;
    proto->get_ieee_1905_security_info = get_sec;
    proto->get_bss_info = get_bss;
    proto->get_op_class_info = get_op_class;
    proto->get_first_sta_info = get_first_sta;
    proto->get_next_sta_info = get_next_sta;
    proto->get_sta_info = get_sta;
    proto->put_sta_info = put_sta;
    proto->get_bss_info_with_mac = get_bss_with_mac;
    proto->put_scan_results = put_scan_res;
    proto->update_ap_mld_info = update_ap_mld;
    proto->update_bsta_mld_info = update_bsta_mld;
    proto->update_assoc_sta_mld_info = update_assoc_sta_mld;
    proto->get_ap_mld_frm_haul_type = get_ap_mld_frm_haul_type;
    proto->get_radio_cap = get_radio_cap;
}
