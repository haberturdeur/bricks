cmake_minimum_required(VERSION 3.16)

idf_component_register(SRCS "idf.cpp"
                       INCLUDE_DIRS "include"
                       REQUIRES events utility esp_event esp_driver_gpio)
