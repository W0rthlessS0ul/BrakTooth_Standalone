set(APP_DIRS
    "."
    "hal_bt"
    "bt_stack"
    "bt_stack/lwBT"
    "payload"
    "ui"
)

idf_component_register(
    SRC_DIRS ${APP_DIRS}
    INCLUDE_DIRS "${CMAKE_SOURCE_DIR}/include" ${APP_DIRS}
)