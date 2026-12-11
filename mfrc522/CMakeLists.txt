cmake_minimum_required(VERSION 3.16)

if(IDF_TARGET STREQUAL "linux")
    idf_component_register(
        INCLUDE_DIRS "include"
        REQUIRES Arduino_MFRC522v2
    )
else()
    set(MFRC522_GPIO_COMPONENT driver)
    if(IDF_VERSION_MAJOR GREATER_EQUAL 6)
        set(MFRC522_GPIO_COMPONENT esp_driver_gpio)
    endif()
    idf_component_register(
        SRCS "src/mfrc522.cpp"
        INCLUDE_DIRS "include"
        REQUIRES ${MFRC522_GPIO_COMPONENT} esp_rom Arduino_MFRC522v2
    )
endif()
