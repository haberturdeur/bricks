idf_component_register(SRCS "main.cpp"
    INCLUDE_DIRS "../../../include"
    REQUIRES esp_driver_usb_serial_jtag esp_timer esp_hw_support log)
target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_20)
