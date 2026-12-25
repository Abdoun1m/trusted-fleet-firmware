#include <inttypes.h>
#include <stdio.h>
#include "esp_app_desc.h"
#include "esp_efuse.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "release.h"

#if CONFIG_TF_STATE_D0
#define STATE "D0"
#elif CONFIG_TF_STATE_D1
#define STATE "D1"
#else
#define STATE "D2"
#endif

void app_main(void)
{
    const esp_app_desc_t *me = esp_app_get_description();
    const esp_partition_t *run = esp_ota_get_running_partition();
#if CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
    printf("TFRESULT BOOT state=%s version=%s secure_version=%" PRIu32 " slot=%s floor=%" PRIu32 "\n",
           STATE, me->version, me->secure_version, run->label, esp_efuse_read_secure_version());
#else
    printf("TFRESULT BOOT state=%s version=%s slot=%s\n", STATE, me->version, run->label);
#endif

    /* Reaching this line is the self-test for now. Confirming also raises the
     * secure-version floor when anti-rollback is on. */
    esp_ota_img_states_t st;
    if (esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
        esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
#if CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
        printf("TFRESULT CONFIRMED %s floor=%" PRIu32 "\n", esp_err_to_name(err), esp_efuse_read_secure_version());
#else
        printf("TFRESULT CONFIRMED %s\n", esp_err_to_name(err));
#endif
    }

    if (release_process_inbox()) {
        fflush(stdout);
        vTaskDelay(pdMS_TO_TICKS(200));
        esp_restart();
    }
    printf("TFRESULT IDLE\n");
}
