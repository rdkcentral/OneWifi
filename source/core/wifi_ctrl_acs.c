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

/*
 * Channel selection requests of the EasyMesh agent.
 *
 * The agent writes the channels a radio must not use to
 * Device.WiFi.X_RDKCENTRAL-COM_StartACS. With several channels left the selection
 * belongs to the platform ACS, which gets the list through the HAL; OneWifi selects
 * when the platform has none or when a single channel is left. The radio
 * configuration is published after every request.
 */

#include "wifi_ctrl_acs.h"
#include "wifi_ctrl.h"
#include "wifi_hal.h"
#include "wifi_hal_rdk_framework.h"
#include "wifi_mgr.h"
#include "wifi_stubs.h"
#include "wifi_util.h"
#include <cjson/cJSON.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ACS_SUBDOC_VERSION "1.0"
#define ACS_SUBDOC_NAME "Acs"
#define ACS_MAX_EXCLUDE_ENTRIES 256
#define ACS_MAX_CHANNELS 64
/* 20 MHz channels the exclusion list of the HAL can take (its chanspec vector). */
#define ACS_MAX_KEEP_OUT_CHANNELS 256

/* No header declares these (wifi_ctrl_queue_handlers.c uses them the same way). */
extern void start_wifi_sched_timer(unsigned int index, wifi_ctrl_t *ctrl, wifi_scheduler_type_t type);
extern int update_wifi_radio_config(int radio_index, wifi_radio_operationParam_t *config,
    wifi_radio_feature_param_t *feat_config);
extern INT wifi_hal_setRadioOperatingParameters(wifi_radio_index_t index, wifi_radio_operationParam_t *operationParam);
extern INT wifi_hal_set_acs_keep_out_chans(wifi_radio_operationParam_t *wifi_radio_oper_param, int radioIndex);

typedef struct {
    uint8_t op_class; /* IEEE 802.11 Annex E operating class */
    uint8_t channel; /* excluded channel of that class */
} acs_exclude_entry_t;

typedef struct {
    int radio_index;
    acs_exclude_entry_t *excl_list; /* allocated, the caller frees */
    int excl_count;
} acs_exclusion_decoded_t;

/* One request on one radio. */
typedef struct {
    wifi_mgr_t *mgr;
    wifi_radio_operationParam_t *oper;
    const acs_exclude_entry_t *excl;
    int excl_count;
    int usable[ACS_MAX_CHANNELS]; /* 20 MHz channels the radio has */
    int usable_len;
    int allowed[ACS_MAX_CHANNELS]; /* those of them the request does not exclude */
    int allowed_len;
    wifi_radio_operationParam_t *scratch; /* copy of oper for trials and for the HAL list */
} acs_request_t;

static int validate_acs_subdoc_header(const cJSON *root)
{
    cJSON *version_obj = cJSON_GetObjectItemCaseSensitive(root, "Version");
    cJSON *subdoc_obj = cJSON_GetObjectItemCaseSensitive(root, "SubDocName");

    if (!cJSON_IsString(version_obj) || version_obj->valuestring == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'Version' is missing or not a string\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    if (0 != strcmp(version_obj->valuestring, ACS_SUBDOC_VERSION)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Unsupported Version '%s', expected '%s'\n", __func__, __LINE__,
            version_obj->valuestring, ACS_SUBDOC_VERSION);
        return RETURN_ERR;
    }
    if (!cJSON_IsString(subdoc_obj) || subdoc_obj->valuestring == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'SubDocName' is missing or not a string\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    if (0 != strcmp(subdoc_obj->valuestring, ACS_SUBDOC_NAME)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Unexpected SubDocName '%s', expected '%s'\n", __func__, __LINE__,
            subdoc_obj->valuestring, ACS_SUBDOC_NAME);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

static int validate_acs_radio_name(const cJSON *root)
{
    cJSON *radio_name_obj = cJSON_GetObjectItemCaseSensitive(root, "RadioName");
    int radioIndex;

    if (!cJSON_IsString(radio_name_obj) || radio_name_obj->valuestring == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'RadioName' is missing or not a string\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    radioIndex = convert_radio_name_to_radio_index(radio_name_obj->valuestring);
    if (radioIndex < 0 || radioIndex >= (int)getNumberRadios()) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Invalid RadioName '%s' (resolved index=%d)\n", __func__, __LINE__,
            radio_name_obj->valuestring, radioIndex);
        return RETURN_ERR;
    }
    return radioIndex;
}

static int validate_acs_list_entry(const cJSON *entry)
{
    cJSON *opclass_obj = cJSON_GetObjectItemCaseSensitive(entry, "opclass");
    cJSON *ch_len_obj = cJSON_GetObjectItemCaseSensitive(entry, "exclude_channels_length");
    cJSON *channels_obj = cJSON_GetObjectItemCaseSensitive(entry, "exclude_channels");
    cJSON *ch = NULL;
    int actual_count;

    if (!cJSON_IsNumber(opclass_obj)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'opclass' is missing or not a number\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    if (opclass_obj->valueint <= 0 || opclass_obj->valueint > 255) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'opclass' value %d out of range [1..255]\n", __func__, __LINE__,
            opclass_obj->valueint);
        return RETURN_ERR;
    }
    if (!cJSON_IsNumber(ch_len_obj)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'exclude_channels_length' is missing or not a number\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }
    if (ch_len_obj->valueint <= 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'exclude_channels_length' must be > 0, got %d\n", __func__, __LINE__,
            ch_len_obj->valueint);
        return RETURN_ERR;
    }
    if (!cJSON_IsArray(channels_obj)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'exclude_channels' is missing or not an array\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    actual_count = cJSON_GetArraySize(channels_obj);
    if (actual_count != ch_len_obj->valueint) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'exclude_channels' size %d != length %d for opclass %d\n", __func__,
            __LINE__, actual_count, ch_len_obj->valueint, opclass_obj->valueint);
        return RETURN_ERR;
    }
    cJSON_ArrayForEach(ch, channels_obj) {
        if (!cJSON_IsNumber(ch)) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Non-numeric channel in opclass %d\n", __func__, __LINE__,
                opclass_obj->valueint);
            return RETURN_ERR;
        }
        if (ch->valueint <= 0 || ch->valueint > 255) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d Channel %d out of range [1..255] in opclass %d\n", __func__,
                __LINE__, ch->valueint, opclass_obj->valueint);
            return RETURN_ERR;
        }
    }
    return RETURN_OK;
}

/**
 * @brief Decode a StartACS request.
 *
 *   { "Version":"1.0", "SubDocName":"Acs", "RadioName":"radio2",
 *     "AcsList":[ {"opclass":115,"exclude_channels_length":2,"exclude_channels":[36,40]} ] }
 *
 * An empty AcsList excludes nothing.
 *
 * @param[in]  json_str  request with its terminator
 * @param[out] decoded   radio and excluded entries; the caller frees excl_list
 * @return RETURN_OK or RETURN_ERR
 */
static int decode_acs_exclusion_json(const char *json_str, acs_exclusion_decoded_t *decoded)
{
    cJSON *root = NULL;
    cJSON *acs_list = NULL;
    cJSON *entry = NULL;
    cJSON *channel_obj = NULL;
    int total_channels = 0;
    int excl_count = 0;

    if (json_str == NULL || decoded == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d NULL input parameter\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    memset(decoded, 0, sizeof(acs_exclusion_decoded_t));
    decoded->radio_index = -1;

    root = cJSON_Parse(json_str);
    if (root == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to parse JSON: %s\n", __func__, __LINE__,
            cJSON_GetErrorPtr() ? cJSON_GetErrorPtr() : "unknown error");
        return RETURN_ERR;
    }

    if (RETURN_OK != validate_acs_subdoc_header(root)) {
        goto err;
    }

    decoded->radio_index = validate_acs_radio_name(root);
    if (decoded->radio_index < 0) {
        goto err;
    }

    acs_list = cJSON_GetObjectItemCaseSensitive(root, "AcsList");
    if (!cJSON_IsArray(acs_list)) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d 'AcsList' is missing or not an array\n", __func__, __LINE__);
        goto err;
    }

    if (0 == cJSON_GetArraySize(acs_list)) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d Empty AcsList, clearing exclusions for radio %d\n", __func__, __LINE__,
            decoded->radio_index);
        cJSON_Delete(root);
        return RETURN_OK;
    }

    cJSON_ArrayForEach(entry, acs_list) {
        cJSON *ch_len_obj;
        if (RETURN_OK != validate_acs_list_entry(entry)) {
            goto err;
        }
        ch_len_obj = cJSON_GetObjectItemCaseSensitive(entry, "exclude_channels_length");
        total_channels += ch_len_obj->valueint;
    }

    if (total_channels > ACS_MAX_EXCLUDE_ENTRIES) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Total exclusion channels %d exceeds maximum %d\n", __func__, __LINE__,
            total_channels, ACS_MAX_EXCLUDE_ENTRIES);
        goto err;
    }

    decoded->excl_list = malloc(sizeof(acs_exclude_entry_t) * total_channels);
    if (decoded->excl_list == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d Failed to allocate %d entries\n", __func__, __LINE__, total_channels);
        goto err;
    }

    cJSON_ArrayForEach(entry, acs_list) {
        cJSON *opclass_obj = cJSON_GetObjectItemCaseSensitive(entry, "opclass");
        cJSON *channels_arr = cJSON_GetObjectItemCaseSensitive(entry, "exclude_channels");
        int op_class = opclass_obj->valueint;

        cJSON_ArrayForEach(channel_obj, channels_arr) {
            decoded->excl_list[excl_count].op_class = (uint8_t)op_class;
            decoded->excl_list[excl_count].channel = (uint8_t)channel_obj->valueint;
            excl_count++;
        }
    }
    decoded->excl_count = excl_count;

    wifi_util_info_print(WIFI_CTRL, "%s:%d Decoded %d exclusion entries for radio %d\n", __func__, __LINE__, excl_count,
        decoded->radio_index);

    cJSON_Delete(root);
    return RETURN_OK;

err:
    cJSON_Delete(root);
    free(decoded->excl_list);
    decoded->excl_list = NULL;
    decoded->excl_count = 0;
    decoded->radio_index = -1;
    return RETURN_ERR;
}

static bool acs_band_is_5g(wifi_freq_bands_t band)
{
    return band == WIFI_FREQUENCY_5_BAND || band == WIFI_FREQUENCY_5L_BAND || band == WIFI_FREQUENCY_5H_BAND;
}

/* Width of an operating class and its slot in channels_per_bandwidth[]; -1 for a class
 * that is not handled (80+80 MHz among them). */
static int acs_opclass_to_bw_slot(uint8_t opclass, wifi_channelBandwidth_t *bw)
{
    switch (opclass) {
    case 81:
    case 82:
    case 115:
    case 118:
    case 121:
    case 124:
    case 125:
    case 131:
    case 136:
        *bw = WIFI_CHANNELBANDWIDTH_20MHZ;
        return 0;
    case 83:
    case 84:
    case 116:
    case 117:
    case 119:
    case 120:
    case 122:
    case 123:
    case 126:
    case 127:
    case 132:
        *bw = WIFI_CHANNELBANDWIDTH_40MHZ;
        return 1;
    case 128:
    case 133:
        *bw = WIFI_CHANNELBANDWIDTH_80MHZ;
        return 2;
    case 129:
    case 134:
        *bw = WIFI_CHANNELBANDWIDTH_160MHZ;
        return 3;
    case 137:
        *bw = WIFI_CHANNELBANDWIDTH_320MHZ;
        return 4;
    default:
        return -1;
    }
}

static bool acs_chan_in_list(const int *list, int len, int ch)
{
    int i;

    for (i = 0; i < len; i++) {
        if (list[i] == ch) {
            return true;
        }
    }
    return false;
}

/* 20 MHz channels of the block of 'width' that holds 'primary'. get_on_channel_scan_list()
 * knows a 20 MHz block only on 2.4 GHz; it is the primary channel on every band. */
static int acs_sub_channels(wifi_freq_bands_t band, wifi_channelBandwidth_t width, int primary, int *sub, int *sub_n)
{
    if (width == WIFI_CHANNELBANDWIDTH_20MHZ) {
        sub[0] = primary;
        *sub_n = 1;
        return 0;
    }
    if (get_on_channel_scan_list(band, width, primary, sub, sub_n) != 0 || *sub_n == 0) {
        return -1;
    }
    return 0;
}

/* Entries of a 2.4 GHz block: a 40 MHz block has one per position of the secondary
 * channel. */
static int acs_24g_block_entries(wifi_channelBandwidth_t width, int primary, acs_exclude_entry_t out[2])
{
    int n = 0;

    if (width == WIFI_CHANNELBANDWIDTH_20MHZ && primary >= 1 && primary <= 14) {
        out[n].op_class = (primary == 14) ? 82 : 81;
        out[n++].channel = (uint8_t)primary;
    } else if (width == WIFI_CHANNELBANDWIDTH_40MHZ) {
        if (primary >= 1 && primary <= 9) {
            out[n].op_class = 83;
            out[n++].channel = (uint8_t)primary;
        }
        if (primary >= 5 && primary <= 13) {
            out[n].op_class = 84;
            out[n++].channel = (uint8_t)primary;
        }
    }
    return n;
}

/* Operating class of a 5 GHz block that starts at 'first', 0 when there is none.
 * '*channel' is set to the center channel for the classes that list it. */
static int acs_5g_block_class(wifi_channelBandwidth_t width, int primary, int first, int *channel)
{
    bool lower = (first == primary);

    switch (width) {
    case WIFI_CHANNELBANDWIDTH_20MHZ:
        return (primary <= 48) ? 115 : (primary <= 64) ? 118 : (primary <= 144) ? 121 : 125;
    case WIFI_CHANNELBANDWIDTH_40MHZ:
        if (primary <= 48) {
            return lower ? 116 : 117;
        }
        if (primary <= 64) {
            return lower ? 119 : 120;
        }
        if (primary <= 144) {
            return lower ? 122 : 123;
        }
        return lower ? 126 : 127;
    case WIFI_CHANNELBANDWIDTH_80MHZ:
        *channel = first + 6;
        return 128;
    case WIFI_CHANNELBANDWIDTH_160MHZ:
        *channel = first + 14;
        return 129;
    default:
        return 0;
    }
}

/* The same for a 6 GHz block. */
static int acs_6g_block_class(wifi_channelBandwidth_t width, int primary, int first, int *channel)
{
    switch (width) {
    case WIFI_CHANNELBANDWIDTH_20MHZ:
        return (primary == 2) ? 136 : 131;
    case WIFI_CHANNELBANDWIDTH_40MHZ:
        *channel = first + 2;
        return 132;
    case WIFI_CHANNELBANDWIDTH_80MHZ:
        *channel = first + 6;
        return 133;
    case WIFI_CHANNELBANDWIDTH_160MHZ:
        *channel = first + 14;
        return 134;
    case WIFI_CHANNELBANDWIDTH_320MHZ:
        *channel = first + 30;
        return 137;
    default:
        return 0;
    }
}

/* (operating class, channel) entries of the block of 'width' with the primary channel
 * 'primary'. 20 and 40 MHz classes list the primary channel, wider classes and the
 * 6 GHz 40 MHz class the center channel. A 5 GHz channel from 149 to 161 has an entry
 * in each of its two classes. Returns the number of entries, 0 when there is no such
 * block. */
static int acs_block_entries(wifi_freq_bands_t band, wifi_channelBandwidth_t width, int primary,
    acs_exclude_entry_t out[2])
{
    int sub[MAX_CHANNELS] = { 0 };
    int sub_n = 0;
    int op_class;
    int channel = primary;
    int n = 0;

    if (band == WIFI_FREQUENCY_2_4_BAND) {
        return acs_24g_block_entries(width, primary, out);
    }
    if (band == WIFI_FREQUENCY_6_BAND && width == WIFI_CHANNELBANDWIDTH_320MHZ) {
        /* 320 MHz blocks overlap: the one the HAL forms on the channel. */
        channel = wifi_get_bw320_center_ch((unsigned int)primary);
        if (primary < channel - 30 || primary > channel + 30 || (primary - (channel - 30)) % 4 != 0) {
            return 0;
        }
        out[n].op_class = 137;
        out[n++].channel = (uint8_t)channel;
        return n;
    }
    if (acs_sub_channels(band, width, primary, sub, &sub_n) != 0) {
        return 0;
    }
    if (acs_band_is_5g(band)) {
        if (width == WIFI_CHANNELBANDWIDTH_20MHZ && primary >= 149 && primary <= 161) {
            out[n].op_class = 124;
            out[n++].channel = (uint8_t)primary;
        }
        op_class = acs_5g_block_class(width, primary, sub[0], &channel);
    } else if (band == WIFI_FREQUENCY_6_BAND) {
        op_class = acs_6g_block_class(width, primary, sub[0], &channel);
    } else {
        return 0;
    }
    if (op_class == 0) {
        return 0;
    }
    out[n].op_class = (uint8_t)op_class;
    out[n++].channel = (uint8_t)channel;
    return n;
}

/* 20 MHz channels of the block an excluded entry stands for, the reverse of
 * acs_block_entries(). A class that lists the center channel is expanded from it, so
 * that every block of the class is covered. Returns -1 for an entry that names no
 * block. */
static int acs_entry_channels(wifi_freq_bands_t band, const acs_exclude_entry_t *entry, wifi_channelBandwidth_t width,
    int *sub, int *sub_n)
{
    int count;
    int first;
    int i;

    switch (entry->op_class) {
    case 83:
        sub[0] = entry->channel;
        sub[1] = entry->channel + 4;
        *sub_n = 2;
        return 0;
    case 84:
        if (entry->channel < 5) {
            return -1;
        }
        sub[0] = entry->channel - 4;
        sub[1] = entry->channel;
        *sub_n = 2;
        return 0;
    case 132:
        count = 2;
        break;
    case 128:
    case 133:
        count = 4;
        break;
    case 129:
    case 134:
        count = 8;
        break;
    case 137:
        count = 16;
        break;
    default:
        return acs_sub_channels(band, width, entry->channel, sub, sub_n);
    }

    first = entry->channel - 2 * (count - 1);
    if (first < 1) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        sub[i] = first + 4 * i;
    }
    *sub_n = count;
    return 0;
}

static bool acs_entry_excluded(const acs_request_t *req, const acs_exclude_entry_t *entry)
{
    int i;

    for (i = 0; i < req->excl_count; i++) {
        if (req->excl[i].op_class == entry->op_class && req->excl[i].channel == entry->channel) {
            return true;
        }
    }
    return false;
}

/* The radio has the operating class of the entry and the class does not list the
 * channel as non-operable. A radio without operating classes is not checked. */
static bool acs_entry_operable(const wifi_radio_operationParam_t *oper, const acs_exclude_entry_t *entry)
{
    unsigned int i;
    unsigned int j;

    if (oper->numOperatingClasses == 0) {
        return true;
    }
    for (i = 0; i < oper->numOperatingClasses && i < MAXNUMOPERCLASSESPERBAND; i++) {
        const wifi_operating_classes_t *oc = &oper->operatingClasses[i];

        if (oc->opClass != entry->op_class) {
            continue;
        }
        for (j = 0; j < oc->numberOfNonOperChan && j < MAXNUMNONOPERABLECHANNELS; j++) {
            if (oc->nonOperable[j] == entry->channel) {
                return false;
            }
        }
        return true;
    }
    return false;
}

/* The capability list can hold channels of no operating class the radio has (2.4 GHz
 * channel 14), which no request can exclude. A 20 MHz channel counts when one of its
 * operating classes is operable. */
static bool acs_chan_operable(const wifi_radio_operationParam_t *oper, int ch)
{
    acs_exclude_entry_t entries[2];
    int n = acs_block_entries(oper->band, WIFI_CHANNELBANDWIDTH_20MHZ, ch, entries);
    int i;

    for (i = 0; i < n; i++) {
        if (acs_entry_operable(oper, &entries[i])) {
            return true;
        }
    }
    return false;
}

/* A 20 MHz channel is excluded when a 20 MHz operating class lists it. */
static bool acs_chan_excluded(const acs_exclude_entry_t *excl, int n, int ch)
{
    wifi_channelBandwidth_t bw;
    int i;

    for (i = 0; i < n; i++) {
        if (acs_opclass_to_bw_slot(excl[i].op_class, &bw) == 0 && excl[i].channel == ch) {
            return true;
        }
    }
    return false;
}

/* Operating class of the 40 MHz block a 2.4 GHz radio forms on 'primary'. The position
 * of the secondary channel cannot be configured: on its operating channel the radio
 * reports the class, elsewhere the HAL takes the channel above when the radio has it. */
static int acs_24g_40mhz_class(const acs_request_t *req, int primary)
{
    if ((int)req->oper->channel == primary && req->oper->channelWidth == WIFI_CHANNELBANDWIDTH_40MHZ &&
        (req->oper->operatingClass == 83 || req->oper->operatingClass == 84)) {
        return (int)req->oper->operatingClass;
    }
    return acs_chan_in_list(req->usable, req->usable_len, primary + 4) ? 83 : 84;
}

/* The operating class of a block has to be allowed as well: with the 40 MHz entry of a
 * channel excluded the radio cannot stay at 40 MHz on it, whatever the 20 MHz entries
 * say. One entry that is operable and not excluded is enough. */
static bool acs_block_class_allowed(const acs_request_t *req, wifi_channelBandwidth_t width, int primary)
{
    acs_exclude_entry_t entries[2];
    int n = acs_block_entries(req->oper->band, width, primary, entries);
    bool ht40_24g = (req->oper->band == WIFI_FREQUENCY_2_4_BAND && width == WIFI_CHANNELBANDWIDTH_40MHZ);
    int i;

    for (i = 0; i < n; i++) {
        if (ht40_24g && entries[i].op_class != acs_24g_40mhz_class(req, primary)) {
            continue;
        }
        if (acs_entry_operable(req->oper, &entries[i]) && !acs_entry_excluded(req, &entries[i])) {
            return true;
        }
    }
    return false;
}

static bool acs_block_has_dfs(wifi_freq_bands_t band, wifi_channelBandwidth_t width, int primary)
{
    int sub[MAX_CHANNELS] = { 0 };
    int sub_n = 0;
    int i;

    if (!acs_band_is_5g(band) || acs_sub_channels(band, width, primary, sub, &sub_n) != 0) {
        return false;
    }
    for (i = 0; i < sub_n; i++) {
        if (is_5g_20M_channel_in_dfs(sub[i])) {
            return true;
        }
    }
    return false;
}

static wifi_channelBandwidth_t acs_width_step_down(wifi_channelBandwidth_t width)
{
    switch (width) {
    case WIFI_CHANNELBANDWIDTH_320MHZ:
        return WIFI_CHANNELBANDWIDTH_160MHZ;
    case WIFI_CHANNELBANDWIDTH_160MHZ:
    case WIFI_CHANNELBANDWIDTH_80_80MHZ:
        return WIFI_CHANNELBANDWIDTH_80MHZ;
    case WIFI_CHANNELBANDWIDTH_80MHZ:
        return WIFI_CHANNELBANDWIDTH_40MHZ;
    default:
        return WIFI_CHANNELBANDWIDTH_20MHZ;
    }
}

/* Widest width the configured operating standards of the radio carry. */
static wifi_channelBandwidth_t acs_variant_max_width(const wifi_radio_operationParam_t *oper)
{
    if (oper->variant & WIFI_80211_VARIANT_BE) {
        return WIFI_CHANNELBANDWIDTH_320MHZ;
    }
    if (oper->variant & (WIFI_80211_VARIANT_AC | WIFI_80211_VARIANT_AX)) {
        return WIFI_CHANNELBANDWIDTH_160MHZ;
    }
    if (oper->variant & WIFI_80211_VARIANT_N) {
        return WIFI_CHANNELBANDWIDTH_40MHZ;
    }
    return WIFI_CHANNELBANDWIDTH_20MHZ;
}

/* A block can be used when its primary channel is allowed, one of its operating class
 * entries is allowed and the radio accepts the combination. */
static bool acs_block_deployable(const acs_request_t *req, int channel, wifi_channelBandwidth_t width)
{
    bool ok;

    ok = width <= acs_variant_max_width(req->oper) && acs_chan_in_list(req->allowed, req->allowed_len, channel) &&
        acs_block_class_allowed(req, width, channel);
    if (ok) {
        req->scratch->channel = (unsigned int)channel;
        req->scratch->channelWidth = width;
        ok = (wifi_radio_operationParam_validation(&req->mgr->hal_cap, req->scratch) == RETURN_OK);
    }
    wifi_util_dbg_print(WIFI_CTRL, "%s:%d band %d channel %d width %d: %s\n", __func__, __LINE__, req->oper->band,
        channel, width, ok ? "deployable" : "not deployable");
    return ok;
}

/* Widest width a request may use. A single allowed channel is an explicit channel and
 * width request, the width may grow up to what the list and the radio allow. While
 * several channels are allowed the list only restricts: the width in use is the
 * limit. */
static wifi_channelBandwidth_t acs_width_ceiling(const acs_request_t *req)
{
    if (req->allowed_len >= 2 && req->oper->channelWidth != 0) {
        return req->oper->channelWidth;
    }
    return (req->oper->channelWidth == WIFI_CHANNELBANDWIDTH_320MHZ) ? WIFI_CHANNELBANDWIDTH_320MHZ :
                                                                       WIFI_CHANNELBANDWIDTH_160MHZ;
}

/* Widest deployable width on 'channel' from 'ceiling' down, 0 when there is none. */
static wifi_channelBandwidth_t acs_widest_width_on_channel(const acs_request_t *req, int channel,
    wifi_channelBandwidth_t ceiling)
{
    wifi_channelBandwidth_t width = ceiling;

    for (;;) {
        if (acs_block_deployable(req, channel, width)) {
            return width;
        }
        if (width == WIFI_CHANNELBANDWIDTH_20MHZ) {
            return (wifi_channelBandwidth_t)0;
        }
        width = acs_width_step_down(width);
    }
}

/* Selection used when the platform has no ACS for the list: the widest deployable
 * width first, at that width a block without DFS channels before one with, and the
 * lowest channel among equals. */
static int acs_find_channel(const acs_request_t *req, wifi_channelBandwidth_t ceiling, int *channel,
    wifi_channelBandwidth_t *width)
{
    wifi_channelBandwidth_t w = ceiling;
    int pass;
    int i;

    for (;;) {
        for (pass = 0; pass < 2; pass++) {
            for (i = 0; i < req->allowed_len; i++) {
                bool dfs = acs_block_has_dfs(req->oper->band, w, req->allowed[i]);

                if (dfs != (pass == 1)) {
                    continue;
                }
                if (acs_block_deployable(req, req->allowed[i], w)) {
                    *channel = req->allowed[i];
                    *width = w;
                    return RETURN_OK;
                }
            }
        }
        if (w == WIFI_CHANNELBANDWIDTH_20MHZ) {
            return RETURN_ERR;
        }
        w = acs_width_step_down(w);
    }
}

/* Hand the excluded channels to the HAL as lists of 20 MHz channels per bandwidth.
 * The list is not kept in the radio configuration: the HAL does not keep it in its copy,
 * and a difference between the two turns the next channel switch into a reconfiguration
 * of the radio. Returns RETURN_OK when the platform ACS took the list and
 * WIFI_HAL_UNSUPPORTED when the platform has none or the list is too long for it. */
static int acs_set_keep_out(int radio_index, const acs_request_t *req)
{
    wifi_radio_operationParam_t *oper = req->scratch;
    int total = 0;
    int i;
    int j;
    int rc;

    memset(oper->channels_per_bandwidth, 0, sizeof(oper->channels_per_bandwidth));
    oper->acs_keep_out_reset = false;

    for (i = 0; i < req->excl_count; i++) {
        wifi_channelBandwidth_t bw = WIFI_CHANNELBANDWIDTH_20MHZ;
        wifi_channels_list_per_bandwidth_t *cl;
        int sub[MAX_CHANNELS] = { 0 };
        int sub_n = 0;
        int slot = acs_opclass_to_bw_slot(req->excl[i].op_class, &bw);

        if (slot < 0 || slot >= MAX_NUM_CHANNELBANDWIDTH_SUPPORTED) {
            wifi_util_dbg_print(WIFI_CTRL, "%s:%d operating class %d not handled\n", __func__, __LINE__,
                req->excl[i].op_class);
            continue;
        }
        for (j = 0; j < i; j++) {
            if (req->excl[j].op_class == req->excl[i].op_class && req->excl[j].channel == req->excl[i].channel) {
                break;
            }
        }
        if (j < i) {
            continue; /* listed twice */
        }
        cl = &oper->channels_per_bandwidth[slot];
        if (cl->num_channels_list >= MAX_CHANNELS ||
            acs_entry_channels(oper->band, &req->excl[i], bw, sub, &sub_n) != 0) {
            continue;
        }
        total += sub_n;
        if (total > ACS_MAX_KEEP_OUT_CHANNELS) {
            /* Too long to hand over: the list of an earlier request is cleared and
             * the radio is treated as one of a platform without a list. */
            wifi_util_info_print(WIFI_CTRL, "%s:%d radio %d: more than %d excluded channels, not given to the HAL\n",
                __func__, __LINE__, radio_index, ACS_MAX_KEEP_OUT_CHANNELS);
            rc = wifi_hal_set_acs_keep_out_chans(NULL, radio_index);
            return (rc == RETURN_OK || rc == WIFI_HAL_UNSUPPORTED) ? WIFI_HAL_UNSUPPORTED : rc;
        }
        memcpy(cl->channels_list[cl->num_channels_list].channels_list, sub, sizeof(sub));
        cl->channels_list[cl->num_channels_list].num_channels = sub_n;
        cl->num_channels_list++;
        cl->chanwidth = bw;
    }

    return wifi_hal_set_acs_keep_out_chans((req->excl_count == 0) ? NULL : oper, radio_index);
}

/* Move the radio and set its automatic channel selection flag. The cached
 * configuration is left as it was when the HAL refuses. */
static int acs_apply(int radio_index, const acs_request_t *req, int channel, wifi_channelBandwidth_t width, bool acs_on)
{
    wifi_radio_operationParam_t *oper = req->oper;
    unsigned int old_channel = oper->channel;
    wifi_channelBandwidth_t old_width = oper->channelWidth;
    unsigned int old_class = oper->operatingClass;
    bool old_acs = oper->autoChannelEnabled;

    wifi_util_info_print(WIFI_CTRL, "%s:%d radio %d channel %d width %d acs %d -> channel %d width %d acs %d\n",
        __func__, __LINE__, radio_index, old_channel, old_width, old_acs, channel, width, acs_on);

    pthread_mutex_lock(&req->mgr->data_cache_lock);
    oper->channel = (unsigned int)channel;
    oper->channelWidth = width;
    oper->autoChannelEnabled = acs_on;
    pthread_mutex_unlock(&req->mgr->data_cache_lock);

    if (wifi_hal_setRadioOperatingParameters(radio_index, oper) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d radio %d: the HAL refused channel %d width %d\n", __func__, __LINE__,
            radio_index, channel, width);
        pthread_mutex_lock(&req->mgr->data_cache_lock);
        oper->channel = old_channel;
        oper->channelWidth = old_width;
        oper->operatingClass = old_class; /* the HAL writes the class of the new channel */
        oper->autoChannelEnabled = old_acs;
        pthread_mutex_unlock(&req->mgr->data_cache_lock);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

static int acs_run_request(int radio_index, acs_request_t *req)
{
    wifi_radio_feature_param_t *feat;
    int operable[ACS_MAX_CHANNELS];
    int operable_len = 0;
    wifi_channelBandwidth_t ceiling;
    wifi_channelBandwidth_t width = (wifi_channelBandwidth_t)0;
    wifi_channelBandwidth_t new_width;
    int new_channel;
    int rc = RETURN_ERR;
    bool acs_on;
    bool acs_changed;
    bool keep;
    bool list_given = false;
    bool platform_selects = false;
    bool applied = false;
    int i;

    feat = (wifi_radio_feature_param_t *)get_wifidb_radio_feat_map((uint8_t)radio_index);
    if (feat == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d no configuration for radio %d\n", __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }

    if (get_allowed_channels(req->oper->band, &req->mgr->hal_cap.wifi_prop.radiocap[radio_index], operable,
            &operable_len, req->oper->DfsEnabled) != RETURN_OK ||
        operable_len == 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d no operable channel on radio %d\n", __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }
    for (i = 0; i < operable_len && req->usable_len < ACS_MAX_CHANNELS; i++) {
        if (!acs_chan_operable(req->oper, operable[i])) {
            continue;
        }
        req->usable[req->usable_len++] = operable[i];
        if (!acs_chan_excluded(req->excl, req->excl_count, operable[i])) {
            req->allowed[req->allowed_len++] = operable[i];
        }
    }
    wifi_util_info_print(WIFI_CTRL, "%s:%d radio %d channel %d width %d: %d operable, %d allowed channels\n", __func__,
        __LINE__, radio_index, req->oper->channel, req->oper->channelWidth, req->usable_len, req->allowed_len);

    if (req->allowed_len == 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d radio %d: the list leaves no channel\n", __func__, __LINE__,
            radio_index);
        return RETURN_ERR;
    }

    acs_on = (req->allowed_len >= 2);
    acs_changed = (acs_on != (bool)req->oper->autoChannelEnabled);
    ceiling = acs_width_ceiling(req);
    if (acs_chan_in_list(req->allowed, req->allowed_len, (int)req->oper->channel)) {
        acs_exclude_entry_t entries[2];

        if (req->oper->channelWidth != 0 &&
            acs_block_entries(req->oper->band, req->oper->channelWidth, (int)req->oper->channel, entries) == 0) {
            /* A width in use that has no operating class entry here, as 80+80 MHz,
             * cannot be excluded and stays. */
            width = req->oper->channelWidth;
        } else {
            width = acs_widest_width_on_channel(req, (int)req->oper->channel, ceiling);
        }
    }
    keep = (width != 0 && width == req->oper->channelWidth);

    if (keep) {
        wifi_util_info_print(WIFI_CTRL, "%s:%d radio %d: channel %d width %d stays\n", __func__, __LINE__, radio_index,
            req->oper->channel, req->oper->channelWidth);
    } else if (acs_on) {
        /* Several channels are allowed: the platform ACS selects when it has taken
         * the list. */
        rc = acs_set_keep_out(radio_index, req);
        list_given = true;
        if (rc == RETURN_OK) {
            wifi_util_info_print(WIFI_CTRL, "%s:%d radio %d: selection left to the platform ACS\n", __func__, __LINE__,
                radio_index);
            platform_selects = true;
        } else if (rc != WIFI_HAL_UNSUPPORTED) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d radio %d: the HAL did not take the list: %d\n", __func__, __LINE__,
                radio_index, rc);
            return RETURN_ERR;
        } else {
            wifi_util_info_print(WIFI_CTRL, "%s:%d radio %d: no platform ACS for the list\n", __func__, __LINE__,
                radio_index);
        }
    }

    if (!keep && !platform_selects) {
        new_channel = (int)req->oper->channel;
        new_width = width;
        /* An allowed channel only changes its width; otherwise another channel. */
        if (width == 0 && acs_find_channel(req, ceiling, &new_channel, &new_width) != RETURN_OK) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d radio %d: no deployable channel\n", __func__, __LINE__,
                radio_index);
            return RETURN_ERR;
        }
        if (acs_apply(radio_index, req, new_channel, new_width, acs_on) != RETURN_OK) {
            return RETURN_ERR;
        }
        applied = true;
    }

    /* With one allowed channel the list follows the move: given first, a platform ACS
     * would find the radio on an excluded channel and start a selection of its own. */
    if (!list_given) {
        rc = acs_set_keep_out(radio_index, req);
        if (rc != RETURN_OK && rc != WIFI_HAL_UNSUPPORTED) {
            wifi_util_error_print(WIFI_CTRL, "%s:%d radio %d: the HAL did not take the list: %d\n", __func__, __LINE__,
                radio_index, rc);
        }
    }

    if (!applied) {
        if (acs_changed && rc == RETURN_OK) {
            /* A platform ACS is switched on or off although the channel stays. */
            if (acs_apply(radio_index, req, (int)req->oper->channel, req->oper->channelWidth, acs_on) != RETURN_OK) {
                return RETURN_ERR;
            }
        } else {
            pthread_mutex_lock(&req->mgr->data_cache_lock);
            req->oper->autoChannelEnabled = acs_on;
            pthread_mutex_unlock(&req->mgr->data_cache_lock);
        }
    }

    update_wifi_radio_config(radio_index, req->oper, feat);
    return RETURN_OK;
}

static int acs_handle_request(int radio_index, const acs_exclude_entry_t *excl, int excl_count)
{
    acs_request_t req = { 0 };
    int rc;

    req.mgr = get_wifimgr_obj();
    if (req.mgr == NULL) {
        return RETURN_ERR;
    }
    req.oper = (wifi_radio_operationParam_t *)get_wifidb_radio_map((uint8_t)radio_index);
    if (req.oper == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d no configuration for radio %d\n", __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }
    req.excl = excl;
    req.excl_count = excl_count;
    /* The structure is too large for the stack. */
    req.scratch = malloc(sizeof(*req.scratch));
    if (req.scratch == NULL) {
        return RETURN_ERR;
    }
    memcpy(req.scratch, req.oper, sizeof(*req.scratch));

    rc = acs_run_request(radio_index, &req);
    free(req.scratch);
    return rc;
}

void process_start_acs_command(wifi_ctrl_t *ctrl, void *data, unsigned int len)
{
    acs_exclusion_decoded_t decoded = { 0 };

    if (ctrl == NULL || data == NULL || len == 0 || ((char *)data)[len - 1] != '\0') {
        wifi_util_error_print(WIFI_CTRL, "%s:%d invalid input\n", __func__, __LINE__);
        return;
    }

    wifi_util_info_print(WIFI_CTRL, "%s:%d StartACS: '%s'\n", __func__, __LINE__, (char *)data);

    if (decode_acs_exclusion_json((const char *)data, &decoded) != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d the request could not be decoded\n", __func__, __LINE__);
        return;
    }

    acs_handle_request(decoded.radio_index, decoded.excl_list, decoded.excl_count);

    /* The agent waits for the radio configuration after every request, also one that
     * changes nothing or fails. */
    ctrl->webconfig_state |= ctrl_webconfig_state_radio_cfg_rsp_pending;
    start_wifi_sched_timer((unsigned int)decoded.radio_index, ctrl, wifi_radio_sched);

    free(decoded.excl_list);
}

bus_error_t set_StartACS(char *name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    acs_exclusion_decoded_t decoded = { 0 };
    const char *payload;
    char *json;
    size_t len;
    int rc;

    (void)user_data;

    if (name == NULL || p_data == NULL) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d invalid input\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }
    payload = (const char *)p_data->raw_data.bytes;
    if (p_data->data_type != bus_data_type_string || payload == NULL || p_data->raw_data_len == 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d wrong data type %x or empty value\n", __func__, __LINE__,
            p_data->data_type);
        return bus_error_invalid_input;
    }

    /* The length may or may not count a terminator: read no further than it says. */
    len = strnlen(payload, p_data->raw_data_len);
    if (len == 0) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d empty value\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }
    json = malloc(len + 1);
    if (json == NULL) {
        return bus_error_out_of_resources;
    }
    memcpy(json, payload, len);
    json[len] = '\0';

    /* Refused here: once queued, nothing would tell the agent that it failed. */
    if (decode_acs_exclusion_json(json, &decoded) != RETURN_OK) {
        free(json);
        return bus_error_invalid_input;
    }
    free(decoded.excl_list);

    rc = push_event_to_ctrl_queue(json, (unsigned int)(len + 1), wifi_event_type_command,
        wifi_event_type_command_start_acs, NULL);
    free(json);
    if (rc != RETURN_OK) {
        wifi_util_error_print(WIFI_CTRL, "%s:%d the request could not be queued\n", __func__, __LINE__);
        return bus_error_general;
    }
    return bus_error_success;
}
