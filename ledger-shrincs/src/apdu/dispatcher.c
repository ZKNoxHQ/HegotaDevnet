#include <stdint.h>
#include <stdbool.h>
#include "buffer.h"
#include "io.h"
#include "ledger_assert.h"
#include "dispatcher.h"
#include "constants.h"
#include "globals.h"
#include "types.h"
#include "sw.h"
#include "get_version.h"
#include "get_app_name.h"
#include "test_settings.h"
#include "handler_shrincs.h"

int apdu_dispatcher(const command_t *cmd) {
    LEDGER_ASSERT(cmd != NULL, "NULL cmd");
    if (cmd->cla != CLA) {
        return io_send_sw(SWO_INVALID_CLA);
    }
    switch (cmd->ins) {
        case GET_VERSION:
            if (cmd->p1 != 0 || cmd->p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
            return handler_get_version();
        case GET_APP_NAME:
            if (cmd->p1 != 0 || cmd->p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
            return handler_get_app_name();
#ifdef HAVE_TEST_INS
        case SET_SETTING:
            if (cmd->lc != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
            return handler_set_setting(cmd->p1, cmd->p2);
#endif
        case SHRINCS_GET_INFO:
            return handler_shrincs_get_info(cmd->p1, cmd->p2, cmd->lc);
        case SHRINCS_KEYGEN:
            return handler_shrincs_keygen(cmd->p1, cmd->p2, cmd->data, cmd->lc);
        case SHRINCS_SIGN:
            return handler_shrincs_sign(cmd->p1, cmd->p2, cmd->data, cmd->lc);
        case SHRINCS_SIGN_RUN:
            return handler_shrincs_sign_run(cmd->p1, cmd->p2, cmd->lc);
        case SHRINCS_GET_SIG:
            return handler_shrincs_get_sig(cmd->p1, cmd->p2, cmd->lc);
        default:
            return io_send_sw(SWO_INVALID_INS);
    }
}
