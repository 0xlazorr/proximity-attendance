idf_component_register(
    SRCS "esp32_station_main.c" "protocol.c" "flash_log.c" "rssi_filter.c" "sha256.c"
    INCLUDE_DIRS "."
    REQUIRES bt nvs_flash mbedtls spi_flash esp_system
)
