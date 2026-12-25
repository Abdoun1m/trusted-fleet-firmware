idf_component_register(SRCS "main.c" "release.c"
                       PRIV_REQUIRES app_update esp_partition efuse mbedtls esp_app_format
                       EMBED_TXTFILES "pub.pem")
