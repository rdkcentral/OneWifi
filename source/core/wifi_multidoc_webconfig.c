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

#ifdef ONEWIFI_RDKB_APP_SUPPORT
#define  WBCFG_MULTI_COMP_SUPPORT 1
#include "webconfig_framework.h"
#include <msgpack.h>
#endif

#include <errno.h>

#include "wifi_ctrl.h"
#include "wifi_mgr.h"
#include "bus.h"
#include "wifi_util.h"
#include "wifi_webconfig.h"

uint32_t get_wifi_blob_version(char* subdoc)
{
    // TODO: implementation
    return 0;
}

int set_wifi_blob_version(char* subdoc,uint32_t version)
{
    // TODO: implementation
    return 0;
}

size_t wifi_vap_cfg_timeout_handler()
{
    wifi_util_info_print(WIFI_CTRL, "%s: Enter max blob timeout value:%d\n", __func__, MAX_WEBCONFIG_HOTSPOT_BLOB_SET_TIMEOUT);
    return MAX_WEBCONFIG_HOTSPOT_BLOB_SET_TIMEOUT;
}

int wifi_vap_cfg_rollback_handler()
{
    wifi_util_info_print(WIFI_CTRL, "%s: Enter\n", __func__);
    return RETURN_OK;
}

size_t webconf_timeout_handler(size_t numOfEntries)
{
    return (numOfEntries * 90);
}

#ifdef ONEWIFI_RDKB_APP_SUPPORT
static int webconf_rollback_handler(void)
{
    //TODO: what should rollback handler do in the context of OneWifi

    wifi_util_info_print(WIFI_CTRL, "%s: Enter\n", __func__);
    return RETURN_OK;
}


/* local functions */
static int decode_ssid_blob(wifi_vap_info_t *vap_info, cJSON *ssid,bool managed_wifi, pErr execRetVal);
static int decode_security_blob(wifi_vap_info_t *vap_info, cJSON *security, pErr execRetVal);
static int update_vap_info(void *data, wifi_vap_info_t *vap_info, pErr execRetVal);
static int update_xfinity_vap_info(cJSON *blob, webconfig_subdoc_data_t *data, pErr execRetVal);
static int update_vap_info_managed_guest(void *data, void *amenities_blob, wifi_vap_info_t *vap_info, int radio_index,bool connected_building_enabled, pErr execRetVal);
static int update_vap_info_managed_xfinity(void *data, wifi_vap_info_t *vap_info,pErr execRetVal);
static int update_vap_info_with_blob_info(void *blob, void *amenities_blob, webconfig_subdoc_data_t *data, const char *vap_prefix, bool managed_wifi, pErr execRetVal);
static int push_blob_data(webconfig_subdoc_data_t *data, webconfig_subdoc_type_t subdoc_type);
static pErr create_execRetVal(void);
static pErr private_home_exec_common_handler(void *blob, const char *vap_prefix, webconfig_subdoc_type_t subdoc_type);
static pErr xfinity_exec_common_handler(cJSON *blob, webconfig_subdoc_type_t subdoc_type);
static int validate_private_home_ssid_param(char *str, pErr execRetVal);
static int validate_private_home_security_param(char *mode_enabled, char*encryption_method, pErr execRetVal, bool is_6g);
static pErr wifi_ignitewifi_exec_handler(void *blob);

void webconf_free_resources(void *arg)
{
    wifi_util_dbg_print(WIFI_CTRL, "%s: Enter\n", __func__);
    if(arg == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Null Input Data\n", __func__);
        return;
    }

    execData *blob_exec_data  = (execData*) arg;
    char *blob_data = (char*)blob_exec_data->user_data;
    if(blob_data != NULL) {
        free(blob_data);
        blob_data = NULL;
    }

    free(blob_exec_data);
}

pErr webconf_config_handler(void *blob)
{
    pErr exec_ret_val = NULL;

    if(blob == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Null blob\n", __func__);
        return exec_ret_val;
    }

    exec_ret_val = (pErr ) malloc (sizeof(Err));
    if (exec_ret_val == NULL ) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return exec_ret_val;
    }

    memset(exec_ret_val,0,(sizeof(Err)));
    exec_ret_val->ErrorCode = BLOB_EXEC_SUCCESS;
    exec_ret_val->ErrorMsg[0] = '\0';

    // push blob to ctrl queue
    push_event_to_ctrl_queue(blob, strlen(blob), wifi_event_type_webconfig, wifi_event_webconfig_set_data_webconfig, NULL);

    wifi_util_dbg_print(WIFI_CTRL, "%s: return success\n", __func__);
    return exec_ret_val;
}

static bool is_wpa3_mode(const char *mode)
{
    return strcmp(mode, "WPA3-Personal") == 0 ||
           strcmp(mode, "WPA3-Personal-Transition") == 0 ||
           strcmp(mode, "WPA3-Personal-Compatibility") == 0 ||
           strcmp(mode, "WPA3-Enterprise") == 0;
}

static int validate_private_home_security_param(char *mode_enabled, char *encryption_method, pErr execRetVal, bool is_6g)
{
     wifi_util_info_print(WIFI_CTRL,"Enter %s mode_enabled=%s,encryption_method=%s\n",__func__,mode_enabled,encryption_method);
     wifi_rfc_dml_parameters_t *rfc_param = (wifi_rfc_dml_parameters_t *) get_ctrl_rfc_parameters();

    if (strcmp(mode_enabled, "None") != 0 &&
        (strcmp(encryption_method, "TKIP") != 0 && strcmp(encryption_method, "AES") != 0 &&
#ifdef CONFIG_IEEE80211BE
        strcmp(encryption_method, "AES+GCMP") != 0 &&
#endif /* CONFIG_IEEE80211BE */
        strcmp(encryption_method, "AES+TKIP") != 0)) {
        wifi_util_error_print(WIFI_CTRL,"%s: Invalid Encryption Method \n",__FUNCTION__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg,"Invalid Encryption Method",sizeof(execRetVal->ErrorMsg)-1);
        }
        return RETURN_ERR;
    }

    if ((strcmp(mode_enabled, "WPA-WPA2-Enterprise") == 0 || 
        strcmp(mode_enabled, "WPA-WPA2-Personal") == 0) &&
        (strcmp(encryption_method, "AES+TKIP") != 0 && strcmp(encryption_method, "AES") != 0)) {
         wifi_util_error_print(WIFI_CTRL,"%s: Invalid Encryption Security Combination\n",__FUNCTION__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg,"Invalid Encryption Security Combination",sizeof(execRetVal->ErrorMsg)-1);
        }
     return RETURN_ERR;
    }

    if (is_wpa3_mode(mode_enabled) &&
#ifdef CONFIG_IEEE80211BE
        strcmp(encryption_method, "AES+GCMP") != 0 &&
#endif /* CONFIG_IEEE80211BE */
        strcmp(encryption_method, "AES") != 0) {
        wifi_util_error_print(WIFI_CTRL,"%s: Invalid Encryption Security Combination\n",__FUNCTION__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg,"Invalid Encryption Security Combination",sizeof(execRetVal->ErrorMsg)-1);
        }
        return RETURN_ERR;
    }

    if( (strcmp(mode_enabled, "WPA3-Personal-Compatibility") == 0) && !rfc_param->wpa3_compatibility_enable) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d RFC for WPA3-Personal-Compatibility is not enabled \n",
            __func__, __LINE__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg,"Invalid Security Mode, RFC for WPA3-Personal-Compatibility is not enabled\n",sizeof(execRetVal->ErrorMsg)-1);
        }
        return RETURN_ERR;
    }
#ifndef CONFIG_IEEE80211BE
    if( is_6g && (strcmp(mode_enabled, "WPA3-Personal-Compatibility") == 0) ) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Device does not support WPA3-Personal-Compatibility for 6GHz\n",
            __func__, __LINE__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg,"Invalid Security Mode, Device does not support WPA3-Personal-Compatibility for 6GHz\n",sizeof(execRetVal->ErrorMsg)-1);
        }
        return RETURN_ERR;
    }
#endif // CONFIG_IEEE80211BE
     wifi_util_info_print(WIFI_CTRL,"%s: securityparam validation passed \n",__FUNCTION__);
    return RETURN_OK;

}
static int validate_private_home_ssid_param(char *ssid_name, pErr execRetVal)
{
    int ssid_len = 0;
    int i = 0;
    wifi_util_info_print(WIFI_CTRL,"Enter %s and ssid_name=%s\n",__func__,ssid_name);
    ssid_len = strlen(ssid_name);
    if ((ssid_len == 0) || (ssid_len > MAX_SSID_NAME_LEN)) {
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg,"Invalid SSID string size",sizeof(execRetVal->ErrorMsg)-1);
        }
        wifi_util_error_print(WIFI_CTRL,"%s: Invalid SSID size for ssid_name %s \n",__FUNCTION__, ssid_name);
        return RETURN_ERR;
    }

    for (i = 0; i < ssid_len; i++) {
        if (!((ssid_name[i] >= ' ') && (ssid_name[i] <= '~'))) {
            wifi_util_error_print(WIFI_CTRL,"%s: Invalid character present in SSID \n",__FUNCTION__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg,"Invalid character in SSID",sizeof(execRetVal->ErrorMsg)-1);
            }
            return RETURN_ERR;
        }
    }

   wifi_util_info_print(WIFI_CTRL,"%s: ssidparam validation passed \n",__FUNCTION__);
  return RETURN_OK;
} 
static int decode_ssid_blob(wifi_vap_info_t *vap_info, cJSON *ssid, bool managed_wifi, pErr execRetVal)
{ 
    char *value;
    cJSON *param;

    wifi_util_info_print(WIFI_CTRL, "SSID blob:\n");
    param = cJSON_GetObjectItem(ssid, "SSID");
    if (param) {
        value = cJSON_GetStringValue(param);
        wifi_util_info_print(WIFI_CTRL, "   \"SSID\": %s\n", value);
        if (validate_private_home_ssid_param(value,execRetVal) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL, "SSID validation failed\n");
            return -1;
        }
        snprintf(vap_info->u.bss_info.ssid, sizeof(vap_info->u.bss_info.ssid), "%s", value);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: missing \"SSID\"\n", __func__);
        return -1;
    }

    param = cJSON_GetObjectItem(ssid, "Enable");
    if (!param) {
       param = cJSON_GetObjectItem(ssid, "Enabled");
    }
    if (param) {
        if (cJSON_IsBool(param)) {
            vap_info->u.bss_info.enabled = cJSON_IsTrue(param) ? true : false;
            wifi_util_info_print(WIFI_CTRL, "   \"Enable\": %s\n", (vap_info->u.bss_info.enabled) ? "true" : "false");
            wifi_util_info_print(WIFI_CTRL, "  \" MDU Enabled\": %d\n", (vap_info->u.bss_info.mdu_enabled = vap_info->u.bss_info.enabled && managed_wifi));
        } else {
            wifi_util_error_print(WIFI_CTRL, "%s: \"Enable\" is not boolean\n", __func__);
            return -1;
        }
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: missing \"Enable\"\n", __func__);
        return -1;
    }
    param = cJSON_GetObjectItem(ssid, "SSIDAdvertisementEnabled");
    if (param) {
        if (cJSON_IsBool(param)) {
            vap_info->u.bss_info.showSsid = cJSON_IsTrue(param) ? true : false;
            wifi_util_info_print(WIFI_CTRL, "   \"SSIDAdvertisementEnabled\": %s\n", (vap_info->u.bss_info.showSsid) ? "true" : "false");
        } else {
            wifi_util_error_print(WIFI_CTRL, "%s: \"SSIDAdvertisementEnabled\" is not boolean\n", __func__);
            return -1;
        }
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: missing \"SSIDAdvertisementEnabled\"\n", __func__);
        return -1;
    }
    if (managed_wifi) {
        param = cJSON_GetObjectItem(ssid, "BssMaxNumSta");
        if (param) {
            vap_info->u.bss_info.bssMaxSta = param->valuedouble;
            wifi_util_info_print(WIFI_CTRL, "   \"BssMax\": %d\n", vap_info->u.bss_info.bssMaxSta);
        } else {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"BssMax\"\n", __func__);
            return -1;
        }
    }

    return 0;
}

static int decode_security_blob(wifi_vap_info_t *vap_info, cJSON *security, pErr execRetVal)
{
    char *value;
    cJSON *param;
    int pass_len = 0;
    char encryption_method[128] = "";
    cJSON *radius_param = NULL;

    if (vap_info == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid input parameters\n", __func__);
        return RETURN_ERR;
    }
    wifi_radius_settings_t *radius_info = &vap_info->u.bss_info.security.u.radius;

    wifi_util_info_print(WIFI_CTRL, "Security blob:\n");

    param = cJSON_GetObjectItem(security, "Passphrase");
    value = NULL;
    pass_len = 0;

    // Non-hotspot VAPs: must validate and copy passphrase
    if (!isVapHotspot(vap_info->vap_index)) {
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"Passphrase\" for VAP %s\n", __func__,
                vap_info->vap_name);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid Passphrase",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        value = cJSON_GetStringValue(param);
        if (!value) {
            wifi_util_error_print(WIFI_CTRL, "%s: Passphrase value is NULL for VAP %s\n", __func__,
                vap_info->vap_name);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid Passphrase",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        pass_len = strlen(value);
        if (pass_len < MIN_PWD_LEN || pass_len > MAX_PWD_LEN) {
            wifi_util_error_print(WIFI_CTRL, "%s: Invalid Passphrase length %d for %s\n", __func__,
                pass_len, vap_info->vap_name);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid Passphrase",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        snprintf(vap_info->u.bss_info.security.u.key.key,
            sizeof(vap_info->u.bss_info.security.u.key.key), "%s", value);
    }

    param = cJSON_GetObjectItem(security, "EncryptionMethod");
    if (!param) {
        wifi_util_error_print(WIFI_CTRL, "%s: missing \"EncryptionMethod\"\n", __func__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg, "Invalid Encryption Method",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        return RETURN_ERR;
    }
    value = cJSON_GetStringValue(param);
    wifi_util_info_print(WIFI_CTRL, "   \"EncryptionMethod\": %s\n", value);
    if (!strcmp(value, "AES")) {
        vap_info->u.bss_info.security.encr = wifi_encryption_aes;
    } else if (!strcmp(value, "AES+TKIP")) {
        vap_info->u.bss_info.security.encr = wifi_encryption_aes_tkip;
    } else if (!strcmp(value, "TKIP")) {
        vap_info->u.bss_info.security.encr = wifi_encryption_tkip;
#ifdef CONFIG_IEEE80211BE
    } else if (!strcmp(value, "AES+GCMP")) {
        vap_info->u.bss_info.security.encr = wifi_encryption_aes_gcmp256;
#endif /* CONFIG_IEEE80211BE */
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: unknown \"EncryptionMethod\n: %s\n", __func__, value);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg, "Invalid Encryption Method",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        return RETURN_ERR;
    }
    snprintf(encryption_method, sizeof(encryption_method), "%s", value);

    param = cJSON_GetObjectItem(security, "ModeEnabled");
    if (!param) {
        param = cJSON_GetObjectItem(security, "Mode");
    }
    if (!param) {
        wifi_util_error_print(WIFI_CTRL, "%s: missing \"ModeEnabled\"\n", __func__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg, "Invalid Security Mode",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        return RETURN_ERR;
    }
    value = cJSON_GetStringValue(param);
    wifi_util_info_print(WIFI_CTRL, "   \"ModeEnabled\": %s\n", value);
    if (!strcmp(value, "None")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_none;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
        vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_psk;
    } else if (!strcmp(value, "Enhanced-Open")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_enhanced_open;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
    } else if (!strcmp(value, "WPA-Personal")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa_personal;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
        vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_psk;
    } else if (!strcmp(value, "WPA2-Personal")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa2_personal;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
        vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_psk;
    } else if (!strcmp(value, "WPA-WPA2-Personal")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa_wpa2_personal;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
        vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_psk;
    } else if (!strcmp(value, "WPA3-Personal")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa3_personal;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_required;
        vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_sae;
    } else if (!strcmp(value, "WPA3-Personal-Transition")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa3_transition;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_optional;
        vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_psk_sae;
    } else if (!strcmp(value, "WPA-Enterprise")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa_enterprise;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
    } else if (!strcmp(value, "WPA2-Enterprise")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa2_enterprise;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
    } else if (!strcmp(value, "WPA-WPA2-Enterprise")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa_wpa2_enterprise;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
    } else if (!strcmp(value, "WPA3-Enterprise")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa3_enterprise;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_required;
    } else if (!strcmp(value, "WPA3-Personal-Compatibility")) {
        vap_info->u.bss_info.security.mode = wifi_security_mode_wpa3_compatibility;
        vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_psk_sae;
        vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
#if defined(CONFIG_IEEE80211BE)
            if( strstr(vap_info->vap_name, "6g") ) {
                vap_info->u.bss_info.security.u.key.type = wifi_security_key_type_sae;
                vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_required;
            }
#endif /* CONFIG_IEEE80211BE */
    } else {
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg, "Invalid Security Mode",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        wifi_util_error_print(WIFI_CTRL, "%s: unknown \"ModeEnabled\": %s\n", __func__, value);
        return RETURN_ERR;
    }

    bool is_6g = strstr(vap_info->vap_name, "6g") ? true : false;
    if (validate_private_home_security_param(value, encryption_method, execRetVal, is_6g) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s: Invalid Encryption Security Combination \n",
            __func__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg, "Invalid Encryption Security Combination",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        return RETURN_ERR;
    }

    param = cJSON_GetObjectItem(security, "MFPConfig");
    if (!param) {
        if (isVapHotspot(vap_info->vap_index)) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"MFPConfig\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid MFPConfig",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }
    } else {
        if (!cJSON_IsString(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"MFPConfig\" is not a string\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid MFPConfig type",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        value = cJSON_GetStringValue(param);
        if (value == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"MFPConfig\" value is NULL\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid MFPConfig",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        wifi_util_info_print(WIFI_CTRL, "   \"MFPConfig\": %s\n", value);

        if (!strcmp(value, "Disabled")) {
            vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_disabled;
        } else if (!strcmp(value, "Optional")) {
            vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_optional;
        } else if (!strcmp(value, "Required")) {
            vap_info->u.bss_info.security.mfp = wifi_mfp_cfg_required;
        } else {
            wifi_util_error_print(WIFI_CTRL, "%s: unknown \"MFPConfig\": %s\n", __func__, value);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid MFPConfig",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }
    }

    if (isVapHotspot(vap_info->vap_index)) {

        radius_param = cJSON_GetObjectItem(security, "RadiusSettings");
        if (!radius_param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"RadiusSettings\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusSettings",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        param = cJSON_GetObjectItem(radius_param, "RadiusServerIPAddr");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"RadiusServerIPAddr\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusServerIPAddr",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsString(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: RadiusServerIPAddr is not a string\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusServerIPAddr",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (strlen(param->valuestring) == 0) {
            wifi_util_info_print(WIFI_CTRL, "%s: RadiusServerIPAddr is NULL\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "RadiusServerIPAddr is NULL",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (decode_ipv4_address(param->valuestring) == webconfig_error_none ||
            decode_ipv6_address(param->valuestring) == webconfig_error_none) {
#ifndef WIFI_HAL_VERSION_3_PHASE2
            strncpy((char *)radius_info->ip, param->valuestring, sizeof(radius_info->ip) - 1);
        } else {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: Validation failed for RadiusServerIPAddr\n",
                __func__, __LINE__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusServerIPAddr",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }
#else
            /* check the INET family and update the radius ip address */
            if (inet_pton(AF_INET, param->valuestring, &(radius_info->ip.u.IPv4addr)) > 0) {
                radius_info->ip.family = wifi_ip_family_ipv4;
            } else if (inet_pton(AF_INET6, param->valuestring, &(radius_info->ip.u.IPv6addr)) > 0) {
                radius_info->ip.family = wifi_ip_family_ipv6;
            } else {
                if (execRetVal) {
                    execRetVal->ErrorCode = VALIDATION_FAILED;
                    strncpy(execRetVal->ErrorMsg, "Invalid RadiusServerIPAddr",
                        sizeof(execRetVal->ErrorMsg) - 1);
                }
                return RETURN_ERR;
            }
#endif
        param = cJSON_GetObjectItem(radius_param, "RadiusServerPort");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"RadiusServerPort\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusServerPort",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsNumber(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"RadiusServerPort\" is not a number\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusServerPort",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        radius_info->port = param->valuedouble;
        wifi_util_info_print(WIFI_CTRL, "   \"RadiusServerPort\": %d\n", radius_info->port);

        param = cJSON_GetObjectItem(radius_param, "RadiusSecret");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"RadiusSecret\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusSecret",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsString(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"RadiusSecret\" is not a string\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RadiusSecret",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        value = cJSON_GetStringValue(param);
        wifi_util_info_print(WIFI_CTRL, "   \"RadiusSecret\": <Masked>\n");
        if (value == NULL) {
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "RadiusSecret is NULL",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }
        strncpy(radius_info->key, value, sizeof(radius_info->key) - 1);

        param = cJSON_GetObjectItem(radius_param, "SecondaryRadiusServerIPAddr");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"SecondaryRadiusServerIPAddr\"\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusServerIPAddr",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsString(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: SecondaryRadiusServerIPAddr is not a string\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusServerIPAddr",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (strlen(param->valuestring) == 0) {
            wifi_util_info_print(WIFI_CTRL, "%s: SecondaryRadiusServerIPAddr is NULL\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "SecondaryRadiusServerIPAddr is NULL",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
        }

        if (decode_ipv4_address(param->valuestring) == webconfig_error_none ||
            decode_ipv6_address(param->valuestring) == webconfig_error_none) {
#ifndef WIFI_HAL_VERSION_3_PHASE2
            strncpy((char *)radius_info->s_ip, param->valuestring, sizeof(radius_info->s_ip) - 1);
        } else {
            wifi_util_error_print(WIFI_WEBCONFIG,
                "%s:%d: Validation failed for SecondaryRadiusServerIPAddr\n", __func__, __LINE__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusServerIPAddr",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }
#else
            /* check the INET family and update the radius ip address */
            if (inet_pton(AF_INET, param->valuestring, &(radius_info->s_ip.u.IPv4addr)) > 0) {
                radius_info->s_ip.family = wifi_ip_family_ipv4;
            } else if (inet_pton(AF_INET6, param->valuestring,
                       &(radius_info->s_ip.u.IPv6addr)) > 0) {
                radius_info->s_ip.family = wifi_ip_family_ipv6;
            } else {
                if (execRetVal) {
                    execRetVal->ErrorCode = VALIDATION_FAILED;
                    strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusServerIPAddr",
                        sizeof(execRetVal->ErrorMsg) - 1);
                }
                return RETURN_ERR;
            }
#endif

        param = cJSON_GetObjectItem(radius_param, "SecondaryRadiusServerPort");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"SecondaryRadiusServerPort\"\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusServerPort",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsNumber(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"SecondaryRadiusServerPort\" is not a number\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusServerPort",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        radius_info->s_port = param->valuedouble;
        wifi_util_info_print(WIFI_CTRL, "   \"SecondaryRadiusServerPort\": %d\n",
            radius_info->s_port);

        param = cJSON_GetObjectItem(radius_param, "SecondaryRadiusSecret");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"SecondaryRadiusSecret\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusSecret",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsString(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"SecondaryRadiusSecret\" is not a string\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SecondaryRadiusSecret",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        value = cJSON_GetStringValue(param);
        wifi_util_info_print(WIFI_CTRL, "   \"SecondaryRadiusSecret\": <Masked>\n");
        if (value == NULL) {
            return RETURN_ERR;
        }
        strncpy(radius_info->s_key, value, sizeof(radius_info->s_key) - 1);
    }

    return RETURN_OK;
}
static int decode_amenities_blob(wifi_vap_info_t *vap_info, cJSON *amenities_blob, pErr execRetVal)
{
    cJSON *param;
    char *json_str = cJSON_Print(amenities_blob);
    wifi_util_info_print(WIFI_CTRL, "Amenities blob: %s\n", json_str);
    param = cJSON_GetObjectItem(amenities_blob, "network_parameters");
    if (param) {
        cJSON *speed_tier_param = cJSON_GetObjectItem(param, "speed_tier");
        if (!speed_tier_param || !cJSON_IsNumber(speed_tier_param)) {
            wifi_util_error_print(WIFI_CTRL,"%s:%d speed_tier not found or not a number!\n",__func__,__LINE__);
            free(json_str);
            return -1;
        } else {
            vap_info->u.bss_info.am_config.npc.speed_tier = speed_tier_param->valueint;
            wifi_util_info_print(WIFI_CTRL, "   \"speed_tier\": %d\n", vap_info->u.bss_info.am_config.npc.speed_tier);
        }
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: missing \"network_parameters\"\n", __func__);
        free(json_str);
        return -1;
    }
    free(json_str);
    return 0;
}

static int update_vap_info(void *data, wifi_vap_info_t *vap_info,pErr execRetVal)
{
    int status = RETURN_OK;
    char *suffix;
    char band[8];
    cJSON *root = NULL;
    cJSON *ssid_obj = NULL;
    cJSON *security_obj = NULL;
    wifi_vap_name_t ssid;
    wifi_vap_name_t security;

    root = cJSON_Parse((char *)data);
    if(root == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: json parse failure\n", __func__);
        return RETURN_ERR;
    }

    suffix = strrchr(vap_info->vap_name, (int)'_');
    if (suffix == NULL) {
        goto done;
    }
    /*
    For products with 5GHz lower and upper band radios like XLE,
    the webconfig will support only the VAP names append with '_5gl'. '_5gh' and '_5gu'.
    The blob is using '_5gl' and '_5gu'. VAP names with '_5gh' will be changed to use '_5gu'.
    */
    if (!strcmp(suffix, "_5gh")) {
        snprintf(band, sizeof(band), "_5gu");
    } else {
        snprintf(band, sizeof(band), "%s", suffix);
    }
    if (!strncmp(vap_info->vap_name, VAP_PREFIX_PRIVATE, strlen(VAP_PREFIX_PRIVATE))) {
        snprintf(ssid, sizeof(wifi_vap_name_t), "private_ssid%s", band);
        snprintf(security, sizeof(wifi_vap_name_t), "private_security%s", band);
    } else if (!strncmp(vap_info->vap_name, VAP_PREFIX_IOT, strlen(VAP_PREFIX_IOT))) {
        snprintf(ssid, sizeof(wifi_vap_name_t), "home_ssid%s", band);
        snprintf(security, sizeof(wifi_vap_name_t), "home_security%s", band);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: No SSID and security info\n", __func__);
        status = RETURN_ERR;
        goto done;
   }

    wifi_util_dbg_print(WIFI_CTRL, "%s: parsing %s and %s blob\n", __func__, ssid, security);
    ssid_obj = cJSON_GetObjectItem(root, ssid);
    if (ssid_obj == NULL) {
        status = RETURN_ERR;
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to get %s SSID\n", __func__,
            vap_info->vap_name);
        goto done;
    }

    security_obj = cJSON_GetObjectItem(root, security);
    if (security_obj == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to get %s security\n", __func__, vap_info->vap_name);
        status = RETURN_ERR;
        goto done;
    }

    /* get SSID */
    if (decode_ssid_blob(vap_info, ssid_obj, false, execRetVal) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to decode SSID blob\n", __func__);
        status = RETURN_ERR;
        goto done;
    }

    /* decode security blob */
    if (decode_security_blob(vap_info, security_obj, execRetVal) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to decode security blob\n", __func__);
        status = RETURN_ERR;
        goto done;
    }

done:
    if (root) {
        cJSON_Delete(root);
    }
    return status;
}

static int update_xfinity_vap_info(cJSON *blob, webconfig_subdoc_data_t *data, pErr execRetVal)
{
    unsigned int radio_index = 0;
    unsigned int vap_array_index = 0;
    unsigned int size = 0;
    cJSON *security_obj = NULL;
    cJSON *interworking_obj = NULL;
    cJSON *cac_obj = NULL;
    wifi_vap_info_t *vap_info = NULL;
    webconfig_subdoc_decoded_data_t *params = &data->u.decoded;
    cJSON *param;
    wifi_mgr_t *g_wifi_mgr = (wifi_mgr_t *)get_wifimgr_obj();

    size = cJSON_GetArraySize(blob);
    cJSON *vb_entry = NULL;
    for (unsigned int i = 0; i < size; i++) {
        vb_entry = cJSON_GetArrayItem(blob, i);

        param = cJSON_GetObjectItem(vb_entry, "VapName");
        if (!param) {
            wifi_util_info_print(WIFI_CTRL, "%s: Missing VapName\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing VapName", sizeof(execRetVal->ErrorMsg) - 1);
            }
            continue;
        }

        if (!cJSON_IsString(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"VapName\" is not string\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid Vapname", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        radio_index = convert_vap_name_to_radio_array_index(&params->hal_cap.wifi_prop,
            param->valuestring);
        if (radio_index == UINT_MAX) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d radio_index is -1\n", __func__, __LINE__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "radio_index is -1", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_array_index = convert_vap_name_to_array_index(&params->hal_cap.wifi_prop,
            param->valuestring);
        if (vap_array_index == UINT_MAX) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d vap_array_index is -1\n", __func__, __LINE__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "vap_array_index is -1", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info = &params->radios[radio_index].vaps.vap_map.vap_array[vap_array_index];

        snprintf(vap_info->vap_name, sizeof(vap_info->vap_name), "%s", param->valuestring);
        wifi_util_info_print(WIFI_CTRL, "   \"VapName\": %s\n", vap_info->vap_name);

        param = cJSON_GetObjectItem(vb_entry, "SSID");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing SSID for vap %s\n", __func__,
                vap_info->vap_name);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing SSID", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsString(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"SSID\" is not string\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SSID", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (validate_private_home_ssid_param(param->valuestring, execRetVal) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL, "SSID validation failed\n");
            if (execRetVal && strlen(execRetVal->ErrorMsg) == 0) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SSID", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }
        snprintf(vap_info->u.bss_info.ssid, sizeof(vap_info->u.bss_info.ssid), "%s",
            param->valuestring);
        wifi_util_info_print(WIFI_CTRL, "   \"SSID\": %s\n", vap_info->u.bss_info.ssid);

        param = cJSON_GetObjectItem(vb_entry, "Enabled");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"Enable\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing Enable", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsBool(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"Enable\" is not boolean\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid Enable", sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.enabled = cJSON_IsTrue(param) ? true : false;
        wifi_util_info_print(WIFI_CTRL, "   \"Enable\": %s\n",
            (vap_info->u.bss_info.enabled) ? "true" : "false");
        if (is_6g_supported_device(&g_wifi_mgr->hal_cap.wifi_prop) &&
            vap_info->u.bss_info.enabled) {
            vap_info->u.bss_info.nbrReportActivated = true;
        }

        param = cJSON_GetObjectItem(vb_entry, "SSIDAdvertisementEnabled");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"SSIDAdvertisementEnabled\"\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing SSIDAdvertisementEnabled",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsBool(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"SSIDAdvertisementEnabled\" is not boolean\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid SSIDAdvertisementEnabled",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.showSsid = cJSON_IsTrue(param) ? true : false;
        wifi_util_info_print(WIFI_CTRL, "   \"SSIDAdvertisementEnabled\": %s\n",
            (vap_info->u.bss_info.showSsid) ? "true" : "false");

        param = cJSON_GetObjectItem(vb_entry, "BssMaxNumSta");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"BssMaxNumSta\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing BssMaxNumSta",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsNumber(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"BssMaxNumSta\" is not a number\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid BssMaxNumSta",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.bssMaxSta = param->valuedouble;
        wifi_util_info_print(WIFI_CTRL, "   \"BssMax\": %d\n", vap_info->u.bss_info.bssMaxSta);

        param = cJSON_GetObjectItem(vb_entry, "IsolationEnable");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"IsolationEnable\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing IsolationEnable",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsBool(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"IsolationEnable\" is not boolean\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid IsolationEnable",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.isolation = cJSON_IsTrue(param) ? true : false;
        wifi_util_info_print(WIFI_CTRL, "   \"IsolationEnable\": %s\n",
            (vap_info->u.bss_info.isolation) ? "true" : "false");

        param = cJSON_GetObjectItem(vb_entry, "ManagementFramePowerControl");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"ManagementFramePowerControl\"\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing ManagementFramePowerControl",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsNumber(param)) {
            wifi_util_error_print(WIFI_CTRL,
                "%s: \"ManagementFramePowerControl\" is not a number\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid ManagementFramePowerControl",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.mgmtPowerControl = param->valuedouble;
        wifi_util_info_print(WIFI_CTRL, "   \"ManagementFramePowerControl\": %d\n",
            vap_info->u.bss_info.mgmtPowerControl);

        param = cJSON_GetObjectItem(vb_entry, "BSSTransitionActivated");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"BSSTransitionActivated\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing BSSTransitionActivated",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsBool(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"BSSTransitionActivated\" is not boolean\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid BSSTransitionActivated",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.bssTransitionActivated = cJSON_IsTrue(param) ? true : false;
        wifi_util_info_print(WIFI_CTRL, "   \"BSSTransitionActivated\": %s\n",
            (vap_info->u.bss_info.bssTransitionActivated) ? "true" : "false");

        param = cJSON_GetObjectItem(vb_entry, "RapidReconnThreshold");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"RapidReconnThreshold\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing RapidReconnThreshold",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsNumber(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"RapidReconnThreshold\" is not a number\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid RapidReconnThreshold",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.rapidReconnThreshold = param->valuedouble;
        wifi_util_info_print(WIFI_CTRL, "   \"RapidReconnThreshold\": %d\n",
            vap_info->u.bss_info.rapidReconnThreshold);

        param = cJSON_GetObjectItem(vb_entry, "RapidReconnCountEnable");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"rapidReconnectEnable\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing rapidReconnectEnable",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsBool(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"rapidReconnectEnable\" is not boolean\n",
                __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid rapidReconnectEnable",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.rapidReconnectEnable = cJSON_IsTrue(param) ? true : false;
        wifi_util_info_print(WIFI_CTRL, "   \"rapidReconnectEnable\": %s\n",
            (vap_info->u.bss_info.rapidReconnectEnable) ? "true" : "false");

        param = cJSON_GetObjectItem(vb_entry, "VapStatsEnable");
        if (!param) {
            wifi_util_error_print(WIFI_CTRL, "%s: missing \"VapStatsEnable\"\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing VapStatsEnable",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        if (!cJSON_IsBool(param)) {
            wifi_util_error_print(WIFI_CTRL, "%s: \"VapStatsEnable\" is not boolean\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Invalid VapStatsEnable",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        vap_info->u.bss_info.vapStatsEnable = cJSON_IsTrue(param) ? true : false;
        wifi_util_info_print(WIFI_CTRL, "   \"VapStatsEnable\": %s\n",
            (vap_info->u.bss_info.vapStatsEnable) ? "true" : "false");

        security_obj = cJSON_GetObjectItem(vb_entry, "Security");
        if (!security_obj) {
            wifi_util_error_print(WIFI_CTRL, "%s: Failed to get %s security\n", __func__,
                vap_info->vap_name);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing Security object",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        /* decode security blob */
        if (decode_security_blob(vap_info, security_obj, execRetVal) != 0) {
            wifi_util_error_print(WIFI_CTRL, "%s: Failed to decode security blob\n", __func__);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Security object validation failed",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        interworking_obj = cJSON_GetObjectItem(vb_entry, "Interworking");
        if (!interworking_obj) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: Interworking object not present for %s\n",
                __FUNCTION__, __LINE__, vap_info->vap_name);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Missing Interworking object",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }
        /* decode interworking object */
        if (decode_interworking_object(interworking_obj, &vap_info->u.bss_info.interworking) !=
            webconfig_error_none) {
            wifi_util_error_print(WIFI_CTRL,
                "%s:%d: Interworking objects validation failed for %s\n", __FUNCTION__, __LINE__,
                vap_info->vap_name);
            if (execRetVal) {
                execRetVal->ErrorCode = VALIDATION_FAILED;
                strncpy(execRetVal->ErrorMsg, "Interworking objects validation failed",
                    sizeof(execRetVal->ErrorMsg) - 1);
            }
            return RETURN_ERR;
        }

        cac_obj = cJSON_GetObjectItem(vb_entry, "VapConnectionControl");
        /*decode cac object */
        if (!cac_obj) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: CAC object not present for %s\n", __FUNCTION__,
                __LINE__, vap_info->vap_name);
        } else {
            if (decode_cac_object(vap_info, cac_obj) != webconfig_error_none) {
                wifi_util_error_print(WIFI_CTRL, "%s:%d: CAC objects validation failed for %s\n",
                    __FUNCTION__, __LINE__, vap_info->vap_name);
                if (execRetVal) {
                    execRetVal->ErrorCode = VALIDATION_FAILED;
                    strncpy(execRetVal->ErrorMsg, "VapConnectionControl object validation failed",
                        sizeof(execRetVal->ErrorMsg) - 1);
                }
                return RETURN_ERR;
            }
        }
    }
    return RETURN_OK;
}

static int update_vap_info_managed_guest(void *data, void *amenities_blob, wifi_vap_info_t *vap_info, int radio_index,bool connected_building_enabled,pErr execRetVal)
{
    int status = RETURN_OK;
    cJSON *root = NULL;
    cJSON *security_obj = NULL;
    cJSON *vb_entry = NULL;
    char repurposed_vap_name[64];
    char ssid[128] = {0};
    char password[128] = {0};
    memset(repurposed_vap_name,0,sizeof(repurposed_vap_name));
    char *saveptr = NULL;
    char *blob = NULL;
    char brval[32];
    memset(brval,0,sizeof(brval));

    if (connected_building_enabled) {
        wifi_util_info_print(WIFI_CTRL, "%s: %d connected_building_enabled %d \n", __func__,__LINE__,connected_building_enabled);
        blob = cJSON_Print((cJSON *)data);
        wifi_util_dbg_print(WIFI_CTRL,"Managed guest  blob is %s\n",blob);
        root = cJSON_Parse(blob);
        if(root == NULL) {
            wifi_util_error_print(WIFI_CTRL, "%s:Managed guest json  parse failure\n", __func__);
            return RETURN_ERR;
        }

        cJSON_ArrayForEach(vb_entry, root) {

            cJSON *blob_vap_name = cJSON_GetObjectItem(vb_entry, "VapName");
            if((blob_vap_name == NULL) || (cJSON_IsString(blob_vap_name) == false)) {
                wifi_util_info_print(WIFI_CTRL, "%s: Missing VapName\n", __func__);
                continue;
            }

            char *blob_vap_name_str = cJSON_GetStringValue(blob_vap_name);
            strncpy(repurposed_vap_name,blob_vap_name_str,sizeof(repurposed_vap_name)-1);
            wifi_util_info_print(WIFI_CTRL, "repurposed_vap_name:%s %s: %d \n",repurposed_vap_name, __func__,__LINE__ );

            if (strstr(blob_vap_name_str,"managed_guest_")) {
                saveptr = strrchr(blob_vap_name_str, (int)'_');
                if (saveptr == NULL) {
                    wifi_util_error_print(WIFI_CTRL, "%s: %d vapname is not proper \n", __func__,__LINE__);
                    goto done;
                }
                snprintf(blob_vap_name_str,strlen(blob_vap_name_str)-1,"lnf_psk%s",saveptr);
            } else {
                wifi_util_error_print(WIFI_CTRL, "%s: %d vapname is not proper \n", __func__,__LINE__);
                goto done;
            }
            if (!strcmp(vap_info->vap_name,blob_vap_name_str)) {
                wifi_util_error_print(WIFI_CTRL, "%s: %d connected_building_enabled %d \n", __func__,__LINE__,connected_building_enabled);

                if (decode_ssid_blob(vap_info, vb_entry, true, execRetVal) != 0) {
                    wifi_util_error_print(WIFI_CTRL, "%s: Failed to decode SSID blob\n", __func__);
                    status = RETURN_ERR;
                    goto done;
                }

                security_obj = cJSON_GetObjectItem(vb_entry, "Security");
                if (security_obj == NULL) {
                    wifi_util_error_print(WIFI_CTRL, "%s: Failed to get %s security\n", __func__, vap_info->vap_name);
                    status = RETURN_ERR;
                    goto done;
                }

                /* decode security blob */
                if (decode_security_blob(vap_info, security_obj, execRetVal) != 0) {
                    wifi_util_error_print(WIFI_CTRL, "%s: Failed to decode security blob\n", __func__);
                    status = RETURN_ERR;
                    goto done;
                }

                if (decode_amenities_blob(vap_info, amenities_blob, execRetVal) != 0) {
                    wifi_util_error_print(WIFI_CTRL, "%s: Failed to decode amenities blob\n", __func__);
                    status = RETURN_ERR;
                    goto done;
                }
                if (strlen(repurposed_vap_name) != 0) {
                    snprintf(vap_info->repurposed_vap_name, sizeof(vap_info->repurposed_vap_name), "%s", repurposed_vap_name);
                }
                strncpy(vap_info->repurposed_bridge_name, "brlan15",
                    sizeof(vap_info->repurposed_bridge_name) - 1);
                int rc = get_managed_guest_bridge(brval, sizeof(brval), radio_index);
                if (rc != 0) {
                    snprintf(vap_info->bridge_name, sizeof(vap_info->bridge_name), "brlan%d",
                        radio_index + 16);
                } else {
                    snprintf(vap_info->bridge_name, sizeof(vap_info->bridge_name), "%s", brval);
                }
            }
        }
    } else {
        wifi_util_info_print(WIFI_CTRL, "%s: %d connected_building_enabled %d \n", __func__,__LINE__,connected_building_enabled);
        snprintf(vap_info->bridge_name, sizeof(vap_info->bridge_name), "br106");
        snprintf(vap_info->repurposed_bridge_name, sizeof(vap_info->repurposed_bridge_name), "br106");
        vap_info->u.bss_info.showSsid = false;
        vap_info->u.bss_info.enabled = true;
        vap_info->u.bss_info.bssMaxSta = 75;
        memset(&vap_info->u.bss_info.security.repurposed_radius,0,sizeof(vap_info->u.bss_info.security.repurposed_radius));
        vap_info->u.bss_info.am_config.npc.speed_tier = 2;
        vap_info->u.bss_info.mdu_enabled = false;
        wifi_hal_get_default_ssid(ssid, vap_info->vap_index);
        wifi_hal_get_default_keypassphrase(password, vap_info->vap_index);
        snprintf(vap_info->u.bss_info.ssid, sizeof(vap_info->u.bss_info.ssid), "%s", ssid);
        snprintf(vap_info->u.bss_info.security.u.key.key, sizeof(vap_info->u.bss_info.security.u.key.key), "%s", password);
        strncpy(vap_info->repurposed_vap_name,"",(strlen(repurposed_vap_name) + 1));
    }
done:
    if (root) {
        cJSON_free(blob);
        cJSON_Delete(root);
    }
    return status;
}
static int update_vap_info_managed_xfinity(void *data, wifi_vap_info_t *vap_info, pErr execRetVal)
{
    int status = RETURN_OK;
    cJSON *root = NULL;
    cJSON *param = NULL;
    bool connected_building_enabled = false;
    char *blob = cJSON_Print((cJSON *)data);

    root = cJSON_Parse(blob);

    if (root == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:Managed xfinity json parse failure\n", __func__);
        return RETURN_ERR;
    }
    param = cJSON_GetObjectItem(root, "connected_building_enabled");

    if (param) {
        if (cJSON_IsBool(param)) {
            connected_building_enabled = cJSON_IsTrue(param) ? true : false;
            wifi_util_dbg_print(WIFI_CTRL, "   \"connected_building_enabled\": %s\n", (connected_building_enabled) ? "true" : "false");
        } else {
            wifi_util_dbg_print(WIFI_CTRL, "%s: \"connected_building_enabled\" is not boolean\n", __func__);
            cJSON_Delete(root);
            return RETURN_ERR;
        }
    } else {
        wifi_util_dbg_print(WIFI_CTRL, "%s: \"connected_building_enabled\" is not present\n", __func__);
    }
    vap_info->u.bss_info.connected_building_enabled = connected_building_enabled;
    wifi_util_info_print(WIFI_CTRL, "  LINE %d \"connected_building_enabled\": %s and vap_name=%s\n", __LINE__,(vap_info->u.bss_info.connected_building_enabled) ? "true" : "false",vap_info->vap_name);
    cJSON_Delete(root);
    return status;
}

static int update_vap_info_with_blob_info(void *blob, void *amenities_blob, webconfig_subdoc_data_t *data, const char *vap_prefix, bool managed_wifi_enabled,pErr execRetVal)
{
    int status = RETURN_OK;
    int num_vaps = 0;
    int vap_index;
    int radio_index = 0;
    int vap_array_index = 0;
    wifi_vap_name_t vap_names[MAX_NUM_RADIOS];
    wifi_vap_name_t vap_names_xfinity[MAX_NUM_RADIOS * 2];

    if (!strcmp(vap_prefix,"hotspot")){
        /* get a list of VAP names */
        num_vaps= get_list_of_hotspot_open(&data->u.decoded.hal_cap.wifi_prop, MAX_NUM_RADIOS, vap_names_xfinity);
        /* get list of hotspot_secure SSID */
        num_vaps += get_list_of_hotspot_secure(&data->u.decoded.hal_cap.wifi_prop, MAX_NUM_RADIOS, &vap_names_xfinity[num_vaps]);
    }
    else {
        num_vaps = get_list_of_vap_names(&data->u.decoded.hal_cap.wifi_prop, vap_names, MAX_NUM_RADIOS, 1, vap_prefix);
    }

    for (int index = 0; index < num_vaps; index++) {
        if (!strcmp(vap_prefix,"hotspot")) {
            /* from VAP name, obtain radio index and array index within the radio */
            vap_index = convert_vap_name_to_index(&data->u.decoded.hal_cap.wifi_prop, vap_names_xfinity[index]);
        } else {
            /* from VAP name, obtain radio index and array index within the radio */
            vap_index = convert_vap_name_to_index(&data->u.decoded.hal_cap.wifi_prop, vap_names[index]);
        }
        status = get_vap_and_radio_index_from_vap_instance(&data->u.decoded.hal_cap.wifi_prop, vap_index, (uint8_t *)&radio_index, (uint8_t *)&vap_array_index);
        if (status == RETURN_ERR) {
            break;
        }
        /* fill the VAP info with current settings */
        if (!strcmp(vap_prefix,"hotspot")) {
            if (update_vap_info_managed_xfinity(blob, &data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index], execRetVal) == RETURN_ERR) {
                status = RETURN_ERR;
                break;
            }
        } else if (!strcmp(vap_prefix,"lnf_psk")) {
            if(update_vap_info_managed_guest(blob, amenities_blob, &data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index], radio_index,managed_wifi_enabled, execRetVal) == RETURN_ERR) {
                status = RETURN_ERR;
                break;
            }
         } else {
            if (update_vap_info(blob, &data->u.decoded.radios[radio_index].vaps.vap_map.vap_array[vap_array_index], execRetVal) == RETURN_ERR) {
                status = RETURN_ERR;
                break;
            }
        }
    }

    return status;
}
static int push_blob_data(webconfig_subdoc_data_t *data, webconfig_subdoc_type_t subdoc_type)
{
    char *str;
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();

    if (webconfig_encode(&ctrl->webconfig, data, subdoc_type) != webconfig_error_none) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d - Failed webconfig_encode for subdoc type %d\n", __FUNCTION__, __LINE__, subdoc_type);
        return RETURN_ERR;
    }

    str = data->u.encoded.raw;
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d: Encoded blob:\n%s\n", __func__, __LINE__, str);
    push_event_to_ctrl_queue(str, strlen(str), wifi_event_type_webconfig, wifi_event_webconfig_set_data_webconfig, NULL);
    if (subdoc_type == webconfig_subdoc_type_xfinity) {
        bool ret_value = hotspot_cfg_sem_wait_duration(MAX_HOTSPOT_BLOB_SET_TIMEOUT);
        if (ret_value == false) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d WebConfig blob apply is failed\n", __func__,
                __LINE__);
            webconfig_data_free(data);
            return RETURN_ERR;
        }
    }
    webconfig_data_free(data);
    return RETURN_OK;
}

static pErr private_home_exec_common_handler(void *blob, const char *vap_prefix, webconfig_subdoc_type_t subdoc_type)
{
    pErr execRetVal = NULL;
    webconfig_subdoc_data_t *data = NULL;
    if (blob == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Null blob\n", __func__);
        return NULL;
    }
    wifi_util_error_print(WIFI_CTRL, "%s: %d\n", __func__,__LINE__);

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d malloc failed to allocate webconfig_subdoc_data_t, size %zu\n", __func__,
            __LINE__, sizeof(webconfig_subdoc_data_t));
        goto done;
    }

    execRetVal = create_execRetVal();
    if (execRetVal == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        goto done;
    }
    webconfig_init_subdoc_data(data);

    if (update_vap_info_with_blob_info(blob, NULL, data, vap_prefix, false, execRetVal) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s: json parse failure\n", __func__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        if (execRetVal->ErrorMsg[0] == '\0') {
            strncpy(execRetVal->ErrorMsg, "Failed to decode subdoc", sizeof(execRetVal->ErrorMsg) - 1);
        }
        goto done;
    }

    if (push_blob_data(data, subdoc_type) != RETURN_OK) {
        execRetVal->ErrorCode = WIFI_HAL_FAILURE;
        strncpy(execRetVal->ErrorMsg, "push_blob_to_ctrl_queue failed", sizeof(execRetVal->ErrorMsg)-1);
        wifi_util_error_print(WIFI_CTRL, "%s: failed to encode %s subdoc\n", \
                              __func__, (subdoc_type == webconfig_subdoc_type_private) ? "private" : "home");
        goto done;
    }

done:
    if (data) {
        free(data);
    }
    return execRetVal;
}

static int connected_subdoc_handler(void *blob, void *amenities_blob, char *vap_prefix, webconfig_subdoc_type_t subdoc_type,bool  managed_wifi_enabled, pErr execRetVal)
{
    int ret = RETURN_ERR;
    wifi_vap_name_t vap_names[MAX_NUM_RADIOS];
    int num_vaps = 0,i = 0, vap_index = 0;
    webconfig_subdoc_data_t *data = NULL;
    wifi_interface_name_t *lnf_psk_ifname = NULL;
    char managed_interfaces[8]; // fOR ENSURING null TERMINATION
    memset(managed_interfaces,0,sizeof(managed_interfaces));

    if (blob == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Null blob\n", __func__);
        return ret;
    }

    data = (webconfig_subdoc_data_t *) malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failed to allocate webconfig_subdoc_data_t, size %d\n", \
                              __func__, sizeof(webconfig_subdoc_data_t));
        goto done;
    }

    webconfig_init_subdoc_data(data);

    if (update_vap_info_with_blob_info(blob, amenities_blob, data, vap_prefix, managed_wifi_enabled, execRetVal) != 0) {
        wifi_util_error_print(WIFI_CTRL, "%s: json parse failure\n", __func__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        if (execRetVal->ErrorMsg[0] == '\0') {
            strncpy(execRetVal->ErrorMsg, "Failed to decode connected subdoc", sizeof(execRetVal->ErrorMsg) - 1);
        }
        goto done;
    }
    if (push_blob_data(data, subdoc_type) != RETURN_OK) {
        execRetVal->ErrorCode = WIFI_HAL_FAILURE;
        strncpy(execRetVal->ErrorMsg, "push_blob_to_ctrl_queue failed", sizeof(execRetVal->ErrorMsg)-1);
        wifi_util_error_print(WIFI_CTRL, "%s: failed to encode %s subdoc\n", \
                              __func__, (subdoc_type == webconfig_subdoc_type_lnf) ? "lnf_psk" : "xfinity");
        goto done;
    }

    if (strcmp(vap_prefix,"lnf_psk")== 0) {
        num_vaps = get_list_of_vap_names(&data->u.decoded.hal_cap.wifi_prop, vap_names, MAX_NUM_RADIOS, 1, VAP_PREFIX_LNF_PSK);

        wifi_util_error_print(WIFI_CTRL, "%s: num_vaps =%d \n", __func__,num_vaps);
        for (i =0; i < num_vaps; i++) {
            unsigned int radio_index;
            vap_index = convert_vap_name_to_index(&data->u.decoded.hal_cap.wifi_prop, vap_names[i]);
            lnf_psk_ifname = get_interface_name_for_vap_index(vap_index,(&data->u.decoded.hal_cap.wifi_prop));

            if ((lnf_psk_ifname != NULL) && managed_wifi_enabled) {
                snprintf(managed_interfaces,sizeof(managed_interfaces),"%s",*lnf_psk_ifname);
                radio_index = convert_vap_name_to_radio_array_index(&data->u.decoded.hal_cap.wifi_prop, vap_names[i]);
                set_managed_guest_interfaces(managed_interfaces, radio_index);
            }
        }
    }
    ret = RETURN_OK;
done:
    if (data) {
        free(data);
    }
   return ret;
}

pErr wifi_private_vap_exec_handler(void *blob)
{
    return private_home_exec_common_handler(blob, VAP_PREFIX_PRIVATE, webconfig_subdoc_type_private);
}

pErr wifi_home_vap_exec_handler(void *blob)
{
    return private_home_exec_common_handler(blob, VAP_PREFIX_IOT, webconfig_subdoc_type_home);

}

pErr wifi_repurposed_vap_exec_handler(void *blob)
{
    pErr execRetVal = NULL;
    webconfig_subdoc_data_t *data = NULL;
    wifi_vap_info_t *vap_info = NULL;
    webconfig_repurposed_vap_t request = webconfig_repurposed_vap_unchanged;
    cJSON *root = NULL;

    if (blob == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: Null blob\n", __func__, __LINE__);
        return NULL;
    }
    execRetVal = create_execRetVal();
    if (execRetVal == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: malloc failure\n", __func__, __LINE__);
        return NULL;
    }

    root = cJSON_Parse((char *)blob);
    if ((root == NULL) || (decode_repurposed_vap_object(root, &request) != webconfig_error_none) ||
        (request == webconfig_repurposed_vap_unchanged)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: %s blob without a boolean %s.Enabled, rejected\n",
            __func__, __LINE__, WIFI_REPURPOSED_VAP_SUBDOC, WIFI_REPURPOSED_VAP_OBJECT);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Invalid " WIFI_REPURPOSED_VAP_OBJECT,
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    if (getRepurposeTargetVapIndex() < 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: no vap to repurpose, %s blob rejected\n", __func__,
            __LINE__, WIFI_REPURPOSED_VAP_SUBDOC);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg,
            WIFI_REPURPOSED_VAP_OBJECT " not supported: no vap to repurpose",
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    if (request == webconfig_repurposed_vap_enable) {
        data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
        vap_info = (wifi_vap_info_t *)malloc(sizeof(wifi_vap_info_t));
        if ((data == NULL) || (vap_info == NULL)) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: malloc failed, %s enable not checked\n",
                __func__, __LINE__, WIFI_REPURPOSED_VAP_SUBDOC);
            execRetVal->ErrorCode = WIFI_HAL_FAILURE;
            strncpy(execRetVal->ErrorMsg, "malloc failure", sizeof(execRetVal->ErrorMsg) - 1);
            goto done;
        }
        webconfig_init_subdoc_data(data);
        if (derive_repurposed_vap_config(&data->u.decoded.hal_cap.wifi_prop,
                data->u.decoded.radios, data->u.decoded.repurposed_vap_wpa2, vap_info) !=
            webconfig_error_none) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d: %s enable not applicable, rejected\n",
                __func__, __LINE__, WIFI_REPURPOSED_VAP_SUBDOC);
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg,
                WIFI_REPURPOSED_VAP_OBJECT " enable not applicable: no repurposed vap config",
                sizeof(execRetVal->ErrorMsg) - 1);
            goto done;
        }
    }

    cJSON_Delete(root);
    root = NULL;
    free(vap_info);
    vap_info = NULL;
    free(data);
    data = NULL;
    switch (apply_repurposed_vap_request(request == webconfig_repurposed_vap_enable,
        MAX_REPURPOSED_VAP_BLOB_APPLY_TIMEOUT)) {
    case RETURN_OK:
        break;
    case ETIMEDOUT:
        execRetVal->ErrorCode = WIFI_HAL_FAILURE;
        strncpy(execRetVal->ErrorMsg, WIFI_REPURPOSED_VAP_OBJECT " not applied in time",
            sizeof(execRetVal->ErrorMsg) - 1);
        break;
    default:
        execRetVal->ErrorCode = WIFI_HAL_FAILURE;
        strncpy(execRetVal->ErrorMsg, (request == webconfig_repurposed_vap_enable) ?
            WIFI_REPURPOSED_VAP_OBJECT " enable failed" : WIFI_REPURPOSED_VAP_OBJECT
            " disable failed", sizeof(execRetVal->ErrorMsg) - 1);
        break;
    }

done:
    if (root != NULL) {
        cJSON_Delete(root);
    }
    free(vap_info);
    free(data);
    return execRetVal;
}

#define MAX_JSON_BUFSIZE 21240

char *unpackDecode(const char* enb)
{
    unsigned long msg_size = 0L;
    unsigned char *msg = NULL;

    msg_size = b64_get_decoded_buffer_size(strlen((char *)enb));
    msg = (unsigned char *) calloc(sizeof(unsigned char), msg_size);
    if (!msg) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,"%s: Failed to allocate memory.\n",__FUNCTION__);
        return NULL;
    }

    msg_size = 0;
    msg_size = b64_decode((unsigned char *)enb, strlen((char *)enb),msg );

    if (msg_size == 0) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,"%s: Failed in Decoding multicomp blob\n",__FUNCTION__);
        free(msg);
        return NULL;
    }

    msgpack_zone msg_z;
    msgpack_object msg_obj;

    msgpack_zone_init(&msg_z, MAX_JSON_BUFSIZE);
    if(msgpack_unpack((const char*)msg, (size_t)msg_size, NULL, &msg_z, &msg_obj) != MSGPACK_UNPACK_SUCCESS) {
        msgpack_zone_destroy(&msg_z);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to unpack blob\n", __func__);
        return NULL;
    }

    char *dej = (char*)malloc(MAX_JSON_BUFSIZE);
    if(dej == NULL) {
        msgpack_zone_destroy(&msg_z);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return NULL;
    }

    memset(dej, 0, MAX_JSON_BUFSIZE);
    int json_len = msgpack_object_print_jsonstr(dej, MAX_JSON_BUFSIZE, msg_obj);
    if(json_len <= 0) {
        msgpack_zone_destroy(&msg_z);
        free(dej);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: json conversion failure\n", __func__);
        return NULL;
    }

    msgpack_zone_destroy(&msg_z);
    free(msg);
//    wifi_util_dbg_print(WIFI_CTRL, "%s, blob\n%s\n", __func__, dej);
    return dej; // decoded, unpacked json - caller should free memory
}

bool webconf_ver_txn(const char* bb, uint32_t *ver, uint16_t *txn)
{
    cJSON *root = cJSON_Parse(bb);
    if(root == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: json parse failure\n", __func__);
        return false;
    }

    cJSON *c_ver = cJSON_GetObjectItemCaseSensitive(root, "version");
    if(c_ver == NULL) {
       cJSON_Delete(root);       wifi_util_error_print(WIFI_CTRL, "%s, Failed to get version\n", __func__ );
       return false;
    }
    cJSON *c_txn = cJSON_GetObjectItem(root, "transaction_id");
    if(c_txn == NULL) {
       cJSON_Delete(root);
       wifi_util_error_print(WIFI_CTRL, "%s, Failed to get transaction_id\n", __func__ );
       return false;
    }

    *ver = (uint32_t)c_ver->valuedouble;
    *txn = (uint16_t)c_txn->valuedouble;
    wifi_util_dbg_print(WIFI_CTRL, "%s, ver: %u, txn: %u\n", __func__, *ver, *txn);

    cJSON_Delete(root);

    return true;
}

pErr wifi_vap_cfg_subdoc_handler(void *data)
{
    pErr execRetVal = NULL;
    unsigned long msg_size = 0L;
    unsigned char *msg = NULL;
    cJSON *vap_blob = NULL;

    execRetVal = create_execRetVal();
    if (execRetVal == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return NULL;
    }
    memset(execRetVal, 0, (sizeof(Err)));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Null blob\n", __func__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg, "Empty subdoc", sizeof(execRetVal->ErrorMsg) - 1);
        }
        return execRetVal;
    }
    msg_size = b64_get_decoded_buffer_size(strlen((char *)data));
    msg = (unsigned char *)calloc(sizeof(unsigned char), msg_size);
    if (!msg) {
        wifi_util_dbg_print(WIFI_WEBCONFIG, "%s: Failed to allocate memory.\n", __FUNCTION__);
        strncpy(execRetVal->ErrorMsg, "Failed to allocate memory",
            sizeof(execRetVal->ErrorMsg) - 1);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        return execRetVal;
    }

    msg_size = 0;
    msg_size = b64_decode((unsigned char *)data, strlen((char *)data), msg);
    if (msg_size == 0) {
        wifi_util_dbg_print(WIFI_WEBCONFIG, "%s: Failed in Decoding multicomp blob\n",
            __FUNCTION__);
        free(msg);
        strncpy(execRetVal->ErrorMsg, "Failed  in Decoding multicomp blob",
            sizeof(execRetVal->ErrorMsg) - 1);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        return execRetVal;
    }

    wifidb_print("%s:%d [Start] Current time:[%llu]\r\n", __func__, __LINE__,
        get_current_ms_time());

    msgpack_zone msg_z;
    msgpack_object msg_obj;

    msgpack_zone_init(&msg_z, MAX_JSON_BUFSIZE);
    if (msgpack_unpack((const char *)msg, (size_t)msg_size, NULL, &msg_z, &msg_obj) !=
        MSGPACK_UNPACK_SUCCESS) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Msg unpack failed", sizeof(execRetVal->ErrorMsg) - 1);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to unpack blob\n", __func__);
        return execRetVal;
    }

    char *blob_buf = (char *)malloc(MAX_JSON_BUFSIZE);
    if (blob_buf == NULL) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "blob mem alloc failure", sizeof(execRetVal->ErrorMsg) - 1);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return execRetVal;
    }
    memset(blob_buf, 0, MAX_JSON_BUFSIZE);
    int json_len = msgpack_object_print_jsonstr(blob_buf, MAX_JSON_BUFSIZE, msg_obj);
    if (json_len <= 0) {
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "json conversion failure", sizeof(execRetVal->ErrorMsg) - 1);
        wifi_util_error_print(WIFI_CTRL, "%s: json conversion failure\n", __func__);
        goto finished;
    }

    // wifi_util_dbg_print(WIFI_CTRL, "%s, blob\n%s\n", __func__, blob_buf);
    cJSON *root = cJSON_Parse(blob_buf);
    if (root == NULL) {
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "json parse failure", sizeof(execRetVal->ErrorMsg) - 1);
        wifi_util_error_print(WIFI_CTRL, "%s: json parse failure\n", __func__);
        cJSON_Delete(root);
        goto finished;
    }

    vap_blob = cJSON_DetachItemFromObject(root, "WifiVapConfig");
    if (vap_blob == NULL) {
        wifi_util_error_print(WIFI_WEBCONFIG, "%s:%d: Validation failed for key:%s\n", __func__,
            __LINE__, "WifiVapConfig");
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Failed to detach WifiVapConfig",
            sizeof(execRetVal->ErrorMsg) - 1);
        cJSON_Delete(root);
        goto finished;
    }
    free(execRetVal);
    execRetVal = xfinity_exec_common_handler(vap_blob, webconfig_subdoc_type_xfinity);

finished:
    free(blob_buf);
    msgpack_zone_destroy(&msg_z);
    free(msg);
    return execRetVal;
}

static pErr xfinity_exec_common_handler(cJSON *blob, webconfig_subdoc_type_t subdoc_type)
{
    pErr execRetVal = NULL;
    webconfig_subdoc_data_t *data = NULL;

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,
            "%s: malloc failed to allocate webconfig_subdoc_data_t, size %d\n", __func__,
            sizeof(webconfig_subdoc_data_t));
        goto done;
    }

    execRetVal = create_execRetVal();
    if (execRetVal == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        goto done;
    }

    webconfig_init_subdoc_data(data);
    // update vap info with blob data
    if (update_xfinity_vap_info(blob, data, execRetVal) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d failed to update xfinity VAP info with blob data\n",
            __func__, __LINE__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        if (execRetVal->ErrorMsg[0] == '\0') {
            strncpy(execRetVal->ErrorMsg, "Failed to update xfinity VAP info",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        goto done;
    }
    if (push_blob_data(data, subdoc_type) != RETURN_OK) {
        execRetVal->ErrorCode = WIFI_HAL_FAILURE;
        strncpy(execRetVal->ErrorMsg, "Failed to push xfinity subdoc",
            sizeof(execRetVal->ErrorMsg) - 1);
        wifi_util_error_print(WIFI_CTRL, "%s:%d failed to encode xfinity subdoc\n", __func__,
            __LINE__);
        goto done;
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d Webconfig blob is applied success\n", __func__,
        __LINE__);
    execRetVal->ErrorCode = BLOB_EXEC_SUCCESS;
    execRetVal->ErrorMsg[0] = '\0';

done:
    free(data);
    cJSON_Delete(blob);
    return execRetVal;
}

static pErr create_execRetVal(void)
{
    pErr execRetVal;

    execRetVal = (pErr) malloc(sizeof(Err));
    if (execRetVal == NULL ) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return execRetVal;
    }

    memset(execRetVal,0,(sizeof(Err)));
    execRetVal->ErrorCode = BLOB_EXEC_SUCCESS;
    execRetVal->ErrorMsg[0] = '\0';

    return execRetVal;
}

static pErr wifi_ignitewifi_exec_handler(void *blob)
{
    pErr execRetVal = NULL;
    webconfig_subdoc_data_t *data = NULL;
    cJSON *root = NULL;
    cJSON *config_array = NULL;
    cJSON *first_item = NULL;
    cJSON *threshold_obj = NULL;
    double link_quality_threshold = 0.0;

    if (blob == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Null blob\n", __func__);
        return NULL;
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d\n", __func__, __LINE__);

    execRetVal = create_execRetVal();
    if (execRetVal == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return NULL;
    }

    root = cJSON_Parse((char *)blob);
    if (root == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: json parse failure\n", __func__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "json parse failure", sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    config_array = cJSON_GetObjectItem(root, "IgniteWiFiConfig");
    if (config_array == NULL || !cJSON_IsArray(config_array) ||
        cJSON_GetArraySize(config_array) == 0) {
        wifi_util_error_print(WIFI_CTRL, "%s: IgniteWiFiConfig not present or empty\n", __func__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "IgniteWiFiConfig not present or empty",
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    first_item = cJSON_GetArrayItem(config_array, 0);
    if (first_item == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: first_item not present\n", __func__, __LINE__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "IgniteWiFiConfig entry not present",
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    threshold_obj = cJSON_GetObjectItem(first_item, "LinkQualityThreshold");
    if (threshold_obj == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: LinkQualityThreshold not present\n", __func__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "LinkQualityThreshold not present",
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    if (cJSON_IsString(threshold_obj) && threshold_obj->valuestring != NULL) {
        link_quality_threshold = strtod(threshold_obj->valuestring, NULL);
    } else {
        wifi_util_error_print(WIFI_CTRL, "%s: LinkQualityThreshold invalid type\n", __func__);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "LinkQualityThreshold invalid type",
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }
    if (link_quality_threshold < 0.0 || link_quality_threshold > 1.0) {
        wifi_util_error_print(WIFI_CTRL, "%s: LinkQualityThreshold %f out of range [0.0, 1.0]\n",
            __func__, link_quality_threshold);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "LinkQualityThreshold out of range",
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d: LinkQualityThreshold=%f\n", __func__, __LINE__,
        link_quality_threshold);

    data = (webconfig_subdoc_data_t *)malloc(sizeof(webconfig_subdoc_data_t));
    if (data == NULL) {
        wifi_util_error_print(WIFI_CTRL,
            "%s:%d malloc failed to allocate webconfig_subdoc_data_t, size %d\n", __func__,
            __LINE__, sizeof(webconfig_subdoc_data_t));
        execRetVal->ErrorCode = WIFI_HAL_FAILURE;
        strncpy(execRetVal->ErrorMsg, "Failed to allocate webconfig subdoc data",
            sizeof(execRetVal->ErrorMsg) - 1);
        goto done;
    }

    webconfig_init_subdoc_data(data);
    data->u.decoded.config.global_parameters.ignite_link_quality_threshold = link_quality_threshold;

    if (push_blob_data(data, webconfig_subdoc_type_wifi_config) != RETURN_OK) {
        execRetVal->ErrorCode = WIFI_HAL_FAILURE;
        strncpy(execRetVal->ErrorMsg, "push_blob_to_ctrl_queue failed",
            sizeof(execRetVal->ErrorMsg) - 1);
        wifi_util_error_print(WIFI_CTRL, "%s: failed to encode wifi_config subdoc\n", __func__);
        goto done;
    }

done:
    if (root) {
        cJSON_Delete(root);
    }
    if (data) {
        free(data);
    }
    return execRetVal;
}

pErr webconf_process_managed_subdoc(void* data)
{
    pErr execRetVal = NULL;
    unsigned long msg_size = 0L;
    unsigned char *msg = NULL;
    int ret = RETURN_ERR;
    bool connected_wifi_enabled = false;

    execRetVal = create_execRetVal();
    if (execRetVal == NULL ) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return NULL;
    }
    memset(execRetVal,0,(sizeof(Err)));
    if(data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Null blob\n", __func__);
        if (execRetVal) {
            execRetVal->ErrorCode = VALIDATION_FAILED;
            strncpy(execRetVal->ErrorMsg, "Empty subdoc", sizeof(execRetVal->ErrorMsg)-1);
        }
        return execRetVal;
    }


    msg_size = b64_get_decoded_buffer_size(strlen((char *)data));
    msg = (unsigned char *) calloc(sizeof(unsigned char), msg_size);
    if (!msg) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s: Failed to allocate memory.\n",__FUNCTION__);
        strncpy(execRetVal->ErrorMsg, "Failed to allocate memory", sizeof(execRetVal->ErrorMsg)-1);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        return execRetVal;
    }

    msg_size = 0;
    msg_size = b64_decode((unsigned char *)data, strlen((char *)data), msg );
    if (msg_size == 0) {
        wifi_util_error_print(WIFI_WEBCONFIG,"%s: Failed in Decoding multicomp blob\n",__FUNCTION__);
        free(msg);
        strncpy(execRetVal->ErrorMsg, "Failed in Decoding multicomp blob", sizeof(execRetVal->ErrorMsg)-1);
        execRetVal->ErrorCode = VALIDATION_FAILED;

        return execRetVal;
    }

    wifidb_print("%s:%d [Start] Current time:[%llu]\r\n", __func__, __LINE__, get_current_ms_time());

    msgpack_zone msg_z;
    msgpack_object msg_obj;

    msgpack_zone_init(&msg_z, MAX_JSON_BUFSIZE);
    if(msgpack_unpack((const char*)msg, (size_t)msg_size, NULL, &msg_z, &msg_obj) != MSGPACK_UNPACK_SUCCESS) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Msg unpack failed", sizeof(execRetVal->ErrorMsg)-1);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to unpack blob\n", __func__);
        return execRetVal;
    }

    char *blob_buf = (char*)malloc(MAX_JSON_BUFSIZE);
    if(blob_buf == NULL) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "blob mem alloc failure", sizeof(execRetVal->ErrorMsg)-1);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return execRetVal;
    }
    memset(blob_buf, 0, MAX_JSON_BUFSIZE);
    int json_len = msgpack_object_print_jsonstr(blob_buf, MAX_JSON_BUFSIZE, msg_obj);
    if(json_len <= 0) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "json conversion failure", sizeof(execRetVal->ErrorMsg)-1);
        free(blob_buf);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: json conversion failure\n", __func__);
        return execRetVal;
    }

    wifi_util_info_print(WIFI_CTRL, "%s, Managed wifi blob\n%s\n", __func__, blob_buf);


    cJSON *root = cJSON_Parse(blob_buf);
    if(root == NULL) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "json parse failure", sizeof(execRetVal->ErrorMsg)-1);
        free(blob_buf);
        free(msg);
        wifi_util_error_print(WIFI_CTRL, "%s: json parse failure\n", __func__);
        return execRetVal;
    }
    cJSON *managed_wifi_enabled = cJSON_GetObjectItem(root, "ManagedWifiEnabled");
    if (managed_wifi_enabled == NULL) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Failed to Get ManagedWifiEnabled", sizeof(execRetVal->ErrorMsg)-1);
        free(blob_buf);
        free(msg);
        cJSON_Delete(root);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to Get ManagedWifiEnabled\n", __func__);
        return execRetVal;
    }
    connected_wifi_enabled = cJSON_IsTrue(managed_wifi_enabled)? true : false;
    wifi_util_dbg_print(WIFI_CTRL,"managed_wifi_enabled is %d\n",connected_wifi_enabled);

    cJSON *amenities_blob = cJSON_DetachItemFromObject(root, "AmenitiesNetworkConfig");
    if (amenities_blob == NULL) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Failed to detach AmenitiesNetworkConfig", sizeof(execRetVal->ErrorMsg)-1);
        free(blob_buf);
        free(msg);
        cJSON_Delete(root);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to detach AmenitiesNetworkConfig\n", __func__);
        return execRetVal;
    }

    cJSON *vap_blob = cJSON_DetachItemFromObject(root, "WifiVapConfig");
    if(vap_blob == NULL) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Failed to detach WifiVapConfig", sizeof(execRetVal->ErrorMsg)-1);
        free(blob_buf);
        free(msg);
        cJSON_Delete(root);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to detach WifiVapConfig\n", __func__);
        return execRetVal;
    }
    ret = connected_subdoc_handler(vap_blob, amenities_blob, VAP_PREFIX_LNF_PSK, webconfig_subdoc_type_lnf, connected_wifi_enabled,  execRetVal);
    if (ret != RETURN_OK) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        if (execRetVal->ErrorMsg[0] == '\0') {
            strncpy(execRetVal->ErrorMsg, "Failed to process connectedbuilding subdoc",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        free(blob_buf);
    free(msg);
        cJSON_Delete(root);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to detach xfinity_blob\n", __func__);
        return execRetVal;
    }
    cJSON *xfinity_blob = cJSON_DetachItemFromObject(root, "xfinityWifiVapConfig");
    if(xfinity_blob == NULL) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        strncpy(execRetVal->ErrorMsg, "Failed to detach xfinity_blob", sizeof(execRetVal->ErrorMsg)-1);
        free(blob_buf);
        free(msg);
        cJSON_Delete(root);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to detach xfinity_blob\n", __func__);
        return execRetVal;
    }

    ret = connected_subdoc_handler(xfinity_blob, NULL, VAP_PREFIX_HOTSPOT, webconfig_subdoc_type_xfinity, connected_wifi_enabled, execRetVal);
    if (ret != RETURN_OK) {
        msgpack_zone_destroy(&msg_z);
        execRetVal->ErrorCode = VALIDATION_FAILED;
        if (execRetVal->ErrorMsg[0] == '\0') {
            strncpy(execRetVal->ErrorMsg, "Failed to process xfinity subdoc",
                sizeof(execRetVal->ErrorMsg) - 1);
        }
        free(blob_buf);
        free(msg);
        cJSON_Delete(root);
        wifi_util_error_print(WIFI_CTRL, "%s: Failed to update connectedbuilding AVPs in  Xfinity vaps \n", __func__);
        return execRetVal;
    }
    if (connected_wifi_enabled) {
        wifi_util_info_print(WIFI_CTRL,"lnf_psk vaps are repurposed to managed_guest\n");
    } else {
        wifi_util_info_print(WIFI_CTRL,"managed_guest vaps are reverted back to lnf_psk\n");
    }


    wifi_util_info_print(WIFI_CTRL,"Managed guest blob is applied successfuly \n");
    cJSON_Delete(root); // don't need this anymore

    execRetVal->ErrorCode = BLOB_EXEC_SUCCESS;
    execRetVal->ErrorMsg[0] = '\0';
    return execRetVal;
}


#endif

int register_multicomp_subdocs()
{
#ifdef ONEWIFI_RDKB_APP_SUPPORT
    // PAM delivers xfinity blob  and connectedbuilding blobs as hotspot,connectedbuilding - so OneWifi will register for both blobs
    char *multi_sub_docs[MULTI_COMP_SUPPORTED_SUBDOC_COUNT+1]= {"hotspot","connectedbuilding",(char *) 0 };
    multiCompSubDocReg *multiCompData = NULL ;
    multiCompData = (multiCompSubDocReg*) malloc(MULTI_COMP_SUPPORTED_SUBDOC_COUNT * sizeof(multiCompSubDocReg));
    memset(multiCompData, 0, MULTI_COMP_SUPPORTED_SUBDOC_COUNT * sizeof(multiCompSubDocReg));
    multiCompSubDocReg *multiCompDataPointer = multiCompData ;
    int j ;

    for (j=0; j < MULTI_COMP_SUPPORTED_SUBDOC_COUNT ; j++ )
    {
        strncpy(multiCompDataPointer->multi_comp_subdoc , multi_sub_docs[j], sizeof(multiCompDataPointer->multi_comp_subdoc)-1) ;
        if ( strcmp(multiCompDataPointer->multi_comp_subdoc,"hotspot") == 0 )
        {
            multiCompDataPointer->executeBlobRequest = wifi_vap_cfg_subdoc_handler;
        }
        else if ( strcmp(multiCompDataPointer->multi_comp_subdoc,"connectedbuilding") == 0 )
        {
            multiCompDataPointer->executeBlobRequest = webconf_process_managed_subdoc;
        }

        multiCompDataPointer->calcTimeout = wifi_vap_cfg_timeout_handler;
        multiCompDataPointer->rollbackFunc = wifi_vap_cfg_rollback_handler;
        multiCompDataPointer->freeResources = NULL;
        multiCompDataPointer++ ;
    }
    multiCompDataPointer = multiCompData ;
    register_MultiComp_subdoc_handler(multiCompData,MULTI_COMP_SUPPORTED_SUBDOC_COUNT);
#endif
    return RETURN_OK;
}
#ifdef ONEWIFI_RDKB_APP_SUPPORT
static char *sub_docs[] = { "privatessid", "homessid", "ignitewifi", WIFI_REPURPOSED_VAP_SUBDOC,
    (char *)0 };
#endif
int register_single_subdocs()
{
#ifdef ONEWIFI_RDKB_APP_SUPPORT
    int sd_sz = sizeof(sub_docs)/sizeof(char*) - 1; // not counting 0 in array

    blobRegInfo *blob_data = (blobRegInfo*) malloc(sd_sz * sizeof(blobRegInfo));
    if (blob_data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s: Malloc error\n", __func__);
        return RETURN_ERR;
    }
    memset(blob_data, 0, sd_sz * sizeof(blobRegInfo));

    blobRegInfo *blob_data_pointer = blob_data;
    for (int i=0 ;i < sd_sz; i++)
    {
        strncpy(blob_data_pointer->subdoc_name, sub_docs[i], sizeof(blob_data_pointer->subdoc_name)-1);
        blob_data_pointer++;
    }
    blob_data_pointer = blob_data;

    getVersion version_get = get_wifi_blob_version;
    setVersion version_set = set_wifi_blob_version;

    register_sub_docs(blob_data, sd_sz, version_get, version_set);

#endif
    return RETURN_OK;

}
void process_managed_wifi_disable ()
{
#ifdef ONEWIFI_RDKB_APP_SUPPORT
    int ret = RETURN_ERR;
    pErr execRetVal = NULL;

    wifi_util_info_print(WIFI_CTRL,"Enter %s:%d\n", __func__, __LINE__);
    execRetVal = create_execRetVal();
    if (execRetVal == NULL ) {
        wifi_util_error_print(WIFI_CTRL, "%s: malloc failure\n", __func__);
        return ;
    }

    cJSON *managed_blob = cJSON_CreateObject();
    cJSON_AddBoolToObject(managed_blob, "connected_building_enabled", false);


    ret = connected_subdoc_handler(managed_blob, NULL, VAP_PREFIX_LNF_PSK, webconfig_subdoc_type_lnf, false,  execRetVal);
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:Managed LNF vaps were not disabled \n", __func__);
    }
    ret = connected_subdoc_handler(managed_blob, NULL, VAP_PREFIX_HOTSPOT, webconfig_subdoc_type_xfinity, false, execRetVal);
    if (ret != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:Managed xfinity vaps were not disabled \n", __func__);
    }

    wifi_util_info_print(WIFI_CTRL,"managed_guest vaps are reverted back to lnf_psk\n");
    free(execRetVal);
    cJSON_Delete(managed_blob);
#endif
}

void webconf_process_private_vap(const char* enb)
{
#ifdef ONEWIFI_RDKB_APP_SUPPORT
    char *blob_buf = unpackDecode(enb);
    if(blob_buf == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s, Invalid Json\n", __func__ );
        return;
    }

    uint32_t t_version = 0;
    uint16_t tx_id = 0;
    if(!webconf_ver_txn(blob_buf, &t_version, &tx_id)) {
        free(blob_buf);
        wifi_util_error_print(WIFI_CTRL, "%s, Invalid json, no version or transaction Id\n", __func__ );
        return;
    }

    execData *execDataPf = (execData*) malloc (sizeof(execData));
    if (execDataPf != NULL) {
        memset(execDataPf, 0, sizeof(execData));
        execDataPf->txid = tx_id;
        execDataPf->version = t_version;
        execDataPf->numOfEntries = 1;
        strncpy(execDataPf->subdoc_name, "privatessid", sizeof(execDataPf->subdoc_name)-1);
        execDataPf->user_data = (void*) blob_buf;
        execDataPf->calcTimeout = webconf_timeout_handler;
        execDataPf->executeBlobRequest = wifi_private_vap_exec_handler;
        execDataPf->rollbackFunc = webconf_rollback_handler;
        execDataPf->freeResources = webconf_free_resources;
        PushBlobRequest(execDataPf);
        wifi_util_info_print(WIFI_CTRL, "%s:%d: PushBlobRequest Complete\n", __func__, __LINE__ );
    }
#endif
}
void webconf_process_home_vap(const char* enb)
{
#ifdef ONEWIFI_RDKB_APP_SUPPORT
    char *blob_buf = unpackDecode(enb);
    if(blob_buf == NULL) {
        wifi_util_dbg_print(WIFI_CTRL, "%s, Invalid Json\n", __func__ );
        return;
    }

    uint32_t t_version = 0;
    uint16_t tx_id = 0;
    if(!webconf_ver_txn(blob_buf, &t_version, &tx_id)) {
        free(blob_buf);
        wifi_util_error_print(WIFI_CTRL, "%s, Invalid json, no version or transaction Id\n", __func__ );
        return;
    }

    execData *execDataPf = (execData*) malloc (sizeof(execData));
    if (execDataPf != NULL) {
        memset(execDataPf, 0, sizeof(execData));
        execDataPf->txid = tx_id;
        execDataPf->version = t_version;
        execDataPf->numOfEntries = 1;
        strncpy(execDataPf->subdoc_name, "homessid", sizeof(execDataPf->subdoc_name)-1);
        execDataPf->user_data = (void*) blob_buf;
        execDataPf->calcTimeout = webconf_timeout_handler;
        execDataPf->executeBlobRequest = wifi_home_vap_exec_handler;
        execDataPf->rollbackFunc = webconf_rollback_handler;
        execDataPf->freeResources = webconf_free_resources;
        PushBlobRequest(execDataPf);
        wifi_util_info_print(WIFI_CTRL, "%s:%d: PushBlobRequest Complete\n", __func__, __LINE__ );
    }
#endif
}

void webconf_process_ignitewifi(const char *enb)
{
#ifdef ONEWIFI_RDKB_APP_SUPPORT
    char *blob_buf = unpackDecode(enb);
    if (blob_buf == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s, Invalid Json\n", __func__);
        return;
    }

    uint32_t t_version = 0;
    uint16_t tx_id = 0;
    if (!webconf_ver_txn(blob_buf, &t_version, &tx_id)) {
        free(blob_buf);
        wifi_util_error_print(WIFI_CTRL, "%s, Invalid json, no version or transaction Id\n",
            __func__);
        return;
    }

    execData *execDataPf = (execData *)malloc(sizeof(execData));
    if (execDataPf != NULL) {
        memset(execDataPf, 0, sizeof(execData));
        execDataPf->txid = tx_id;
        execDataPf->version = t_version;
        execDataPf->numOfEntries = 1;
        strncpy(execDataPf->subdoc_name, "ignitewifi", sizeof(execDataPf->subdoc_name) - 1);
        execDataPf->user_data = (void *)blob_buf;
        execDataPf->calcTimeout = webconf_timeout_handler;
        execDataPf->executeBlobRequest = wifi_ignitewifi_exec_handler;
        execDataPf->rollbackFunc = webconf_rollback_handler;
        execDataPf->freeResources = webconf_free_resources;
        PushBlobRequest(execDataPf);
        wifi_util_info_print(WIFI_CTRL, "%s:%d: PushBlobRequest Complete\n", __func__, __LINE__);
    }
#endif
}

void webconf_process_repurposed_vap(const char *enb)
{
#ifdef ONEWIFI_RDKB_APP_SUPPORT
    char *blob_buf = unpackDecode(enb);
    if (blob_buf == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d: %s blob: invalid msgpack\n", __func__, __LINE__,
            WIFI_REPURPOSED_VAP_SUBDOC);
        return;
    }

    uint32_t t_version = 0;
    uint16_t tx_id = 0;
    if (!webconf_ver_txn(blob_buf, &t_version, &tx_id)) {
        free(blob_buf);
        wifi_util_error_print(WIFI_CTRL, "%s:%d: %s blob: no version or transaction id\n", __func__,
            __LINE__, WIFI_REPURPOSED_VAP_SUBDOC);
        return;
    }

    execData *execDataPf = (execData *)malloc(sizeof(execData));
    if (execDataPf == NULL) {
        free(blob_buf);
        wifi_util_error_print(WIFI_CTRL, "%s:%d: %s blob: malloc failure\n", __func__, __LINE__,
            WIFI_REPURPOSED_VAP_SUBDOC);
        return;
    }
    memset(execDataPf, 0, sizeof(execData));
    execDataPf->txid = tx_id;
    execDataPf->version = t_version;
    execDataPf->numOfEntries = 1;
    strncpy(execDataPf->subdoc_name, WIFI_REPURPOSED_VAP_SUBDOC,
        sizeof(execDataPf->subdoc_name) - 1);
    execDataPf->user_data = (void *)blob_buf;
    execDataPf->calcTimeout = webconf_timeout_handler;
    execDataPf->executeBlobRequest = wifi_repurposed_vap_exec_handler;
    execDataPf->rollbackFunc = webconf_rollback_handler;
    execDataPf->freeResources = webconf_free_resources;
    PushBlobRequest(execDataPf);
    wifi_util_info_print(WIFI_CTRL, "%s:%d: %s blob version:%u txid:%u pushed\n", __func__,
        __LINE__, WIFI_REPURPOSED_VAP_SUBDOC, t_version, tx_id);
#endif
}

extern wifi_mgr_t g_wifi_mgr;

webconfig_error_t webconfig_multi_doc_init()
{
    webconfig_multi_doc_t *desc;
    webconfig_t *config;

    //config  = get_webconfig_obj();
    config = &g_wifi_mgr.ctrl.webconfig;

    desc = &config->multi_doc_desc;

    desc->register_func = register_multicomp_subdocs;
    register_multicomp_subdocs();
    wifi_util_info_print(WIFI_CTRL, "%s:%d: register_multicomp_subdocs\n", __func__, __LINE__ );

    return webconfig_error_none;
}


webconfig_error_t webconfig_single_doc_init()
{
    webconfig_single_doc_t *desc;
    webconfig_t *config;

    //config  = get_webconfig_obj();
    config = &g_wifi_mgr.ctrl.webconfig;
    desc = &config->single_doc_desc;

    desc->register_func = register_single_subdocs;
    register_single_subdocs();
    wifi_util_info_print(WIFI_CTRL, "%s:%d: register_single_subdocs \n", __func__, __LINE__ );
    return webconfig_error_none;
}
