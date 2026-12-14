/*
 * Copyright (c) 2003 EISLAB, Lulea University of Technology.
 * All rights reserved. 
 * 
 * Redistribution and use in source and binary forms, with or without modification, 
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission. 
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED 
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF 
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT 
 * SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, 
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT 
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS 
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN 
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING 
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY 
 * OF SUCH DAMAGE.
 *
 * This file is part of the lwBT Bluetooth stack.
 * 
 * Author: Conny Ohult <conny@sm.luth.se>
 *
 */

/* Modified for BrakS (Braktooth Standalone), 2026 W0rthlessS0ul */

#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>

typedef uint8_t  u8_t;
typedef int8_t   s8_t;
typedef uint16_t u16_t;
typedef int16_t  s16_t;
typedef uint32_t u32_t;
typedef int32_t  s32_t;
typedef int8_t   err_t;

#define ERR_OK    0
#define ERR_MEM  -1
#define ERR_BUF  -2
#define ERR_VAL  -6
#define ERR_ARG  -11
#define ERR_CONN -13

#define PACK_STRUCT_STRUCT __attribute__((packed))

#define LWIP_DBG_ON  1
#define LWIP_DBG_OFF 0
#define L2CAP_DEBUG  LWIP_DBG_OFF
#define SDP_DEBUG    LWIP_DBG_OFF

#define LWIP_DEBUGF(debug, message) do { if (debug) { printf message; } } while (0)
#define LWIP_ASSERT(message, assertion) do { if (!(assertion)) { printf("ASSERT: %s\n", message); } } while (0)

#define pbuf         lwbt_pbuf
#define pbuf_alloc   lwbt_pbuf_alloc
#define pbuf_free    lwbt_pbuf_free
#define pbuf_header  lwbt_pbuf_header
#define pbuf_realloc lwbt_pbuf_realloc
#define pbuf_chain   lwbt_pbuf_chain
#define pbuf_dechain lwbt_pbuf_dechain

typedef enum {
    MEMP_L2CAP_PCB,
    MEMP_L2CAP_PCB_LISTEN,
    MEMP_L2CAP_SIG,
    MEMP_L2CAP_SEG,
    MEMP_SDP_PCB,
    MEMP_SDP_RECORD,
    MEMP_MAX
} lwbt_memp_t;

void *lwbt_memp_malloc(lwbt_memp_t type);
void  lwbt_memp_free(lwbt_memp_t type, void *mem);

struct bd_addr {
    u8_t addr[6];
};

#define bd_addr_set(dst, src) memcpy((dst)->addr, (src)->addr, 6)
#define bd_addr_cmp(a, b)     (memcmp((a)->addr, (b)->addr, 6) == 0)

#define HCI_ACL_HDR_LEN 4

struct hci_acl_hdr {
    u16_t conhdl_pb_bc;
    u16_t len;
} PACK_STRUCT_STRUCT;

typedef enum { PBUF_RAM = 0 } pbuf_type;
typedef enum { PBUF_RAW = 0 } pbuf_layer;

struct pbuf {
    struct lwbt_pbuf *next;
    void             *payload;
    u16_t             tot_len;
    u16_t             len;
    u16_t             ref;
    u8_t             *buf_base;
    u16_t             alloc_size;
};

struct lwbt_pbuf *pbuf_alloc(pbuf_layer layer, u16_t length, pbuf_type type);
u8_t              pbuf_free(struct lwbt_pbuf *p);
u8_t              pbuf_header(struct lwbt_pbuf *p, s16_t header_size_increment);
void              pbuf_realloc(struct lwbt_pbuf *p, u16_t new_len);
void              pbuf_chain(struct lwbt_pbuf *h, struct lwbt_pbuf *t);
struct lwbt_pbuf *pbuf_dechain(struct lwbt_pbuf *p);

u16_t lp_pdu_maxsize(void);
err_t lp_acl_write(struct bd_addr *bdaddr, struct lwbt_pbuf *p, u16_t len, u8_t pb);
err_t lp_write_flush_timeout(struct bd_addr *bdaddr, u16_t flushto);
u8_t  lp_is_connected(struct bd_addr *bdaddr);
err_t lp_connect_req(struct bd_addr *bdaddr, u8_t role_switch);

#define L2CAP_MTU                    672
#define L2CAP_OUT_FLUSHTO            0xFFFF
#define L2CAP_RTX                    60
#define L2CAP_ERTX                   120
#define L2CAP_MAXRTX                 2
#define L2CAP_CFG_TO                 30

#define SDP_PSM                      0x0001
#define RFCOMM_PSM                   0x0003
#define BNEP_PSM                     0x000F

#define L2CAP_HDR_LEN                4
#define L2CAP_SIGHDR_LEN             4
#define L2CAP_CFGOPTHDR_LEN          2

#define L2CAP_CONN_REQ_SIZE          4
#define L2CAP_CONN_RSP_SIZE          8
#define L2CAP_CFG_RSP_SIZE           6
#define L2CAP_DISCONN_RSP_SIZE       4
#define L2CAP_CFG_REQ_SIZE           4
#define L2CAP_DISCONN_REQ_SIZE       4
#define L2CAP_CMD_REJ_SIZE           2

#define L2CAP_CMD_REJ                0x01
#define L2CAP_CONN_REQ               0x02
#define L2CAP_CONN_RSP               0x03
#define L2CAP_CFG_REQ                0x04
#define L2CAP_CFG_RSP                0x05
#define L2CAP_DISCONN_REQ            0x06
#define L2CAP_DISCONN_RSP            0x07
#define L2CAP_ECHO_REQ               0x08
#define L2CAP_ECHO_RSP               0x09
#define L2CAP_INFO_REQ               0x0A
#define L2CAP_INFO_RSP               0x0B

#define L2CAP_NULL_CID               0x0000
#define L2CAP_SIG_CID                0x0001
#define L2CAP_CONNLESS_CID           0x0002
#define L2CAP_MIN_CID                0x0040
#define L2CAP_MAX_CID                0xFFFF

#define L2CAP_CFG_MTU                0x01
#define L2CAP_FLUSHTO                0x02
#define L2CAP_QOS                    0x03

#define L2CAP_MTU_LEN                2
#define L2CAP_FLUSHTO_LEN            2
#define L2CAP_QOS_LEN                22

#define L2CAP_CFG_SUCCESS            0x0000
#define L2CAP_CFG_UNACCEPT           0x0001
#define L2CAP_CFG_REJ                0x0002
#define L2CAP_CFG_UNKNOWN            0x0003
#define L2CAP_CFG_TIMEOUT            0xEEEE

#define L2CAP_QOS_NO_TRAFFIC         0x00
#define L2CAP_QOS_BEST_EFFORT        0x01
#define L2CAP_QOS_GUARANTEED         0x02

#define L2CAP_CMD_NOT_UNDERSTOOD     0x0000
#define L2CAP_MTU_EXCEEDED           0x0001
#define L2CAP_INVALID_CID            0x0002

#define L2CAP_CONN_SUCCESS           0x0000
#define L2CAP_CONN_PND               0x0001
#define L2CAP_CONN_REF_PSM           0x0002
#define L2CAP_CONN_REF_SEC           0x0003
#define L2CAP_CONN_REF_RES           0x0004
#define L2CAP_CONN_CFG_TO            0x0005

#define L2CAP_ECHO_RCVD              0x00
#define L2CAP_ECHO_TO                0x01

#define L2CAP_ACL_START              0x02
#define L2CAP_ACL_CONT               0x01

#define L2CAP_CFG_DEFAULT_INMTU      672
#define L2CAP_CFG_DEFAULT_OUTFLUSHTO 0xFFFF

#define L2CAP_CFG_IR                 0x01
#define L2CAP_CFG_IN_SUCCESS         0x02
#define L2CAP_CFG_OUT_SUCCESS        0x04
#define L2CAP_CFG_OUT_REQ            0x08

struct l2cap_hdr {
    u16_t len;
    u16_t cid;
};

struct l2cap_sig_hdr {
    u8_t  code;
    u8_t  id;
    u16_t len;
};

struct l2cap_cfgopt_hdr {
    u8_t type;
    u8_t len;
};

enum l2cap_state {
    L2CAP_CLOSED, L2CAP_LISTEN, W4_L2CAP_CONNECT_RSP, W4_L2CA_CONNECT_RSP, L2CAP_CONFIG,
    L2CAP_OPEN, W4_L2CAP_DISCONNECT_RSP, W4_L2CA_DISCONNECT_RSP
};

struct l2cap_sig {
    struct l2cap_sig *next;
    struct lwbt_pbuf *p;
    u16_t sigid;
    u16_t ertx;
    u8_t  rtx;
    u8_t  nrtx;
};

struct l2cap_cfg {
    u16_t inmtu;
    u16_t outmtu;
    u16_t influshto;
    u16_t outflushto;
    struct lwbt_pbuf *opt;
    u8_t  cfgto;
    u8_t  l2capcfg;
};

struct l2cap_seg {
    struct l2cap_seg *next;
    struct bd_addr    bdaddr;
    struct lwbt_pbuf *p;
    u16_t             len;
    struct l2cap_hdr *l2caphdr;
    struct l2cap_pcb *pcb;
};

struct l2cap_pcb {
    struct l2cap_pcb *next;
    enum l2cap_state  state;
    void             *callback_arg;
    u16_t             scid;
    u16_t             dcid;
    u16_t             psm;
    u16_t             ursp_id;
    u8_t              encrypt;
    struct l2cap_sig *unrsp_sigs;
    struct bd_addr    remote_bdaddr;
    struct l2cap_cfg  cfg;

    err_t (* l2ca_connect_cfm)(void *arg, struct l2cap_pcb *pcb, u16_t result, u16_t status);
    err_t (* l2ca_disconnect_cfm)(void *arg, struct l2cap_pcb *pcb);
    err_t (* l2ca_pong)(void *arg, struct l2cap_pcb *pcb, u8_t result);
    err_t (* l2ca_connect_ind)(void *arg, struct l2cap_pcb *pcb, err_t err);
    err_t (* l2ca_disconnect_ind)(void *arg, struct l2cap_pcb *pcb, err_t err);
    err_t (* l2ca_timeout_ind)(void *arg, struct l2cap_pcb *newpcb, err_t err);
    err_t (* l2ca_recv)(void *arg, struct l2cap_pcb *pcb, struct lwbt_pbuf *p, err_t err);
};

struct l2cap_pcb_listen {
    struct l2cap_pcb_listen *next;
    enum l2cap_state         state;
    void                    *callback_arg;
    u16_t                    psm;
    err_t (* l2ca_connect_ind)(void *arg, struct l2cap_pcb *pcb, err_t err);
};

void  l2cap_init(void);
void  l2cap_tmr(void);
struct l2cap_pcb *l2cap_new(void);
err_t l2cap_close(struct l2cap_pcb *pcb);
void  l2cap_reset_all(void);
void  l2cap_arg(struct l2cap_pcb *pcb, void *arg);
#define l2cap_psm(pcb) ((pcb)->psm)

err_t l2cap_connect_ind(struct l2cap_pcb *lpcb, u8_t psm,
                        err_t (* l2ca_connect_ind)(void *arg, struct l2cap_pcb *pcb, err_t err));
void  l2cap_disconnect_ind(struct l2cap_pcb *pcb,
                           err_t (* l2ca_disconnect_ind)(void *arg, struct l2cap_pcb *newpcb, err_t err));
void  l2cap_timeout_ind(struct l2cap_pcb *pcb,
                        err_t (* l2ca_timeout_ind)(void *arg, struct l2cap_pcb *newpcb, err_t err));
void  l2cap_recv(struct l2cap_pcb *pcb,
                 err_t (* l2ca_recv)(void *arg, struct l2cap_pcb *pcb, struct lwbt_pbuf *p, err_t err));

err_t l2ca_connect_req(struct l2cap_pcb *pcb, struct bd_addr *bdaddr, u16_t psm, u8_t role_switch,
                       err_t (* l2ca_connect_cfm)(void *arg, struct l2cap_pcb *lpcb, u16_t result, u16_t status));
err_t l2ca_config_req(struct l2cap_pcb *pcb);
err_t l2ca_disconnect_req(struct l2cap_pcb *pcb,
                          err_t (* l2ca_disconnect_cfm)(void *arg, struct l2cap_pcb *pcb));
err_t l2ca_datawrite(struct l2cap_pcb *pcb, struct lwbt_pbuf *p);
err_t l2ca_ping(struct bd_addr *bdaddr, struct l2cap_pcb *tpcb,
                err_t (* l2ca_pong)(void *arg, struct l2cap_pcb *pcb, u8_t result));

void  l2cap_input(struct lwbt_pbuf *p, struct bd_addr *bdaddr);
void  lp_connect_cfm(struct bd_addr *bdaddr, u8_t encrypt_mode, err_t err);
void  lp_connect_ind(struct bd_addr *bdaddr);
void  lp_disconnect_ind(struct bd_addr *bdaddr);

err_t l2cap_signal(struct l2cap_pcb *pcb, u8_t code, u16_t ursp_id, struct bd_addr *remote_bdaddr,
                   struct lwbt_pbuf *data);
err_t l2cap_rexmit_signal(struct l2cap_pcb *pcb, struct l2cap_sig *sig);
u8_t  l2cap_next_sigid(void);

#define L2CA_ACTION_CONN_CFM(pcb,result,status,ret) if((pcb)->l2ca_connect_cfm != NULL) (ret = (pcb)->l2ca_connect_cfm((pcb)->callback_arg,(pcb),(result),(status)))
#define L2CA_ACTION_DISCONN_CFM(pcb,ret) if((pcb)->l2ca_disconnect_cfm != NULL) (ret = (pcb)->l2ca_disconnect_cfm((pcb)->callback_arg,(pcb)))
#define L2CA_ACTION_PING_CFM(pcb,result,ret) if((pcb)->l2ca_pong != NULL) (ret = (pcb)->l2ca_pong((pcb)->callback_arg,(pcb),(result)))
#define L2CA_ACTION_CONN_IND(pcb,err,ret) if((pcb)->l2ca_connect_ind != NULL) (ret = (pcb)->l2ca_connect_ind((pcb)->callback_arg,(pcb),(err)))
#define L2CA_ACTION_DISCONN_IND(pcb,err,ret) \
    if((pcb)->l2ca_disconnect_ind != NULL) { \
        LWIP_DEBUGF(L2CAP_DEBUG, ("l2cap_disconnect_ind called\n")); \
        (ret = (pcb)->l2ca_disconnect_ind((pcb)->callback_arg,(pcb),(err))); \
    } else { \
        l2cap_close(pcb); \
    }
#define L2CA_ACTION_TO_IND(pcb,err,ret) if((pcb)->l2ca_timeout_ind != NULL) (ret = (pcb)->l2ca_timeout_ind((pcb)->callback_arg,(pcb),(err)))
#define L2CA_ACTION_RECV(pcb,p,err,ret) \
    if((pcb)->l2ca_recv != NULL) { \
        (ret = (pcb)->l2ca_recv((pcb)->callback_arg,(pcb),(p),(err))); \
    } else { \
        pbuf_free(p); \
    }

#define L2CAP_OPTH_TYPE(hdr) (((hdr)->type) & 0x7f)
#define L2CAP_OPTH_TOA(hdr)  (((hdr)->type) >> 7)

extern struct l2cap_pcb_listen *l2cap_listen_pcbs;
extern struct l2cap_pcb        *l2cap_active_pcbs;
extern struct l2cap_pcb        *l2cap_tmp_pcb;
extern struct l2cap_sig        *l2cap_tmp_sig;
extern struct l2cap_seg        *l2cap_tmp_inseg;

#define L2CAP_REG(pcbs, npcb) do { (npcb)->next = *(pcbs); *(pcbs) = (npcb); } while(0)
#define L2CAP_RMV(pcbs, npcb) do { \
    if(*(pcbs) == (npcb)) { *(pcbs) = (*pcbs)->next; } \
    else for(l2cap_tmp_pcb = *(pcbs); l2cap_tmp_pcb != NULL; l2cap_tmp_pcb = l2cap_tmp_pcb->next) { \
        if(l2cap_tmp_pcb->next != NULL && l2cap_tmp_pcb->next == (npcb)) { l2cap_tmp_pcb->next = (npcb)->next; break; } \
    } \
    (npcb)->next = NULL; \
} while(0)

#define L2CAP_SIG_REG(ursp_sigs, nsig) do { nsig->next = *ursp_sigs; *ursp_sigs = nsig; } while(0)
#define L2CAP_SIG_RMV(ursp_sigs, nsig) do { \
    if(*ursp_sigs == nsig) { *ursp_sigs = (*ursp_sigs)->next; } \
    else for(l2cap_tmp_sig = *ursp_sigs; l2cap_tmp_sig != NULL; l2cap_tmp_sig = l2cap_tmp_sig->next) { \
        if(l2cap_tmp_sig->next != NULL && l2cap_tmp_sig->next == nsig) { l2cap_tmp_sig->next = nsig->next; break; } \
    } \
    nsig->next = NULL; \
} while(0)

#define L2CAP_SEG_REG(segs, nseg) do { nseg->next = *segs; *segs = nseg; } while(0)
#define L2CAP_SEG_RMV(segs, nseg) do { \
    if(*segs == nseg) { *segs = (*segs)->next; } \
    else for(l2cap_tmp_inseg = *segs; l2cap_tmp_inseg != NULL; l2cap_tmp_inseg = l2cap_tmp_inseg->next) { \
        if(l2cap_tmp_inseg->next != NULL && l2cap_tmp_inseg->next == nseg) { l2cap_tmp_inseg->next = nseg->next; break; } \
    } \
    nseg->next = NULL; \
} while(0)

#define SDP_DE_TYPE_NIL   (0<<3)
#define SDP_DE_TYPE_UINT  (1<<3)
#define SDP_DE_TYPE_STCI  (2<<3)
#define SDP_DE_TYPE_UUID  (3<<3)
#define SDP_DE_TYPE_STR   (4<<3)
#define SDP_DE_TYPE_BOOL  (5<<3)
#define SDP_DE_TYPE_DES   (6<<3)
#define SDP_DE_TYPE_DEA   (7<<3)
#define SDP_DE_TYPE_URL   (8<<3)

#define SDP_DE_SIZE_8     0x0
#define SDP_DE_SIZE_16    0x1
#define SDP_DE_SIZE_32    0x2
#define SDP_DE_SIZE_64    0x3
#define SDP_DE_SIZE_128   0x4
#define SDP_DE_SIZE_N1    0x5
#define SDP_DE_SIZE_N2    0x6
#define SDP_DE_SIZE_N4    0x7

#define SDP_DES_SIZE8     (SDP_DE_TYPE_DES  | SDP_DE_SIZE_N1)
#define SDP_DES_SIZE16    (SDP_DE_TYPE_DES  | SDP_DE_SIZE_N2)
#define SDP_UINT8         (SDP_DE_TYPE_UINT | SDP_DE_SIZE_8)
#define SDP_UINT16        (SDP_DE_TYPE_UINT | SDP_DE_SIZE_16)
#define SDP_UINT32        (SDP_DE_TYPE_UINT | SDP_DE_SIZE_32)
#define SDP_UUID16        (SDP_DE_TYPE_UUID | SDP_DE_SIZE_16)
#define SDP_UUID128       (SDP_DE_TYPE_UUID | SDP_DE_SIZE_128)

#define SDP_ERR_PDU       0x01
#define SDP_SS_PDU        0x02
#define SDP_SSR_PDU       0x03
#define SDP_SA_PDU        0x04
#define SDP_SAR_PDU       0x05
#define SDP_SSA_PDU       0x06
#define SDP_SSAR_PDU      0x07

#define SDP_PDUHDR_LEN      5
#define SDP_ATTRIBIDHDR_LEN 3
#define SDP_SSR_LEN         4
#define SDP_SRHDL_SIZE      4
#define SDP_MAX_SRHDLS      12

struct sdp_hdr {
    u8_t  pdu;
    u16_t id;
    u16_t len;
} PACK_STRUCT_STRUCT;

struct sdp_record {
    struct sdp_record *next;
    u32_t  hdl;
    u8_t  *record_de_list;
    u16_t  len;
};

struct sdp_pcb {
    struct sdp_pcb   *next;
    struct l2cap_pcb *l2cappcb;
    u16_t             tid;
    void             *callback_arg;
    void (* service_searched)(void *arg, struct sdp_pcb *pcb, u16_t tot_src, u16_t curr_src, u32_t *rhdls);
    void (* attributes_recv)(void *arg, struct sdp_pcb *pcb, u16_t attribl_bc, struct lwbt_pbuf *p);
    void (* attributes_searched)(void *arg, struct sdp_pcb *pcb, u16_t attribl_bc, struct lwbt_pbuf *p);
};

void sdp_init(void);
struct sdp_pcb *sdp_new(struct l2cap_pcb *l2cappcb);
void sdp_free(struct sdp_pcb *pcb);
void sdp_reset_all(void);
void sdp_arg(struct sdp_pcb *pcb, void *arg);
err_t sdp_service_search_req(struct sdp_pcb *pcb, u8_t *ssp, u8_t ssplen, u16_t max_src,
                             void (* service_searched)(void *arg, struct sdp_pcb *pcb, u16_t tot_src, u16_t curr_src, u32_t *rhdls));
err_t sdp_service_attrib_req(struct sdp_pcb *pcb, u32_t srhdl, u16_t max_abc, u8_t *attrids, u8_t attrlen,
                             void (* attributes_recv)(void *arg, struct sdp_pcb *pcb, u16_t attribl_bc, struct lwbt_pbuf *p));
err_t sdp_service_search_attrib_req(struct sdp_pcb *pcb, u16_t max_abc, u8_t *ssp, u8_t ssplen, u8_t *attrids, u8_t attrlen,
                                    void (* attributes_searched)(void *arg, struct sdp_pcb *pcb, u16_t attribl_bc, struct lwbt_pbuf *p));

struct sdp_record *sdp_record_new(u8_t *record_de_list, u16_t rlen);
void  sdp_record_free(struct sdp_record *record);
err_t sdp_register_service(struct sdp_record *record);
void  sdp_unregister_service(struct sdp_record *record);

void  sdp_lp_disconnected(struct l2cap_pcb *l2cappcb);
err_t sdp_recv(void *arg, struct l2cap_pcb *pcb, struct lwbt_pbuf *p, err_t err);

#define SDP_DE_TYPE(type_size) ((type_size) & 0xF8)
#define SDP_DE_SIZE(type_size) ((type_size) & 0x07)

#define SDP_ACTION_SERVICE_SEARCHED(pcb,tot_src,curr_src,rhdls) if((pcb)->service_searched != NULL) ((pcb)->service_searched((pcb)->callback_arg,(pcb),(tot_src),(curr_src),(rhdls)))
#define SDP_ACTION_ATTRIB_RECV(pcb,attribl_bc,p) if((pcb)->attributes_recv != NULL) ((pcb)->attributes_recv((pcb)->callback_arg,(pcb),(attribl_bc),(p)))
#define SDP_ACTION_ATTRIB_SEARCHED(pcb,attribl_bc,p) if((pcb)->attributes_searched != NULL) ((pcb)->attributes_searched((pcb)->callback_arg,(pcb),(attribl_bc),(p)))

extern struct sdp_pcb    *sdp_pcbs;
extern struct sdp_pcb    *sdp_tmp_pcb;
extern struct sdp_record *sdp_server_records;
extern struct sdp_record *sdp_tmp_record;

#define SDP_REG(pcbs, npcb) do { npcb->next = *pcbs; *pcbs = npcb; } while(0)
#define SDP_RMV(pcbs, npcb) do { \
    if(*pcbs == npcb) { *pcbs = (*pcbs)->next; } \
    else for(sdp_tmp_pcb = *pcbs; sdp_tmp_pcb != NULL; sdp_tmp_pcb = sdp_tmp_pcb->next) { \
        if(sdp_tmp_pcb->next != NULL && sdp_tmp_pcb->next == npcb) { sdp_tmp_pcb->next = npcb->next; break; } \
    } \
    npcb->next = NULL; \
} while(0)

#define SDP_RECORD_REG(records, record) do { record->next = *records; *records = record; } while(0)
#define SDP_RECORD_RMV(records, record) do { \
    if(*records == record) { *records = (*records)->next; } \
    else for(sdp_tmp_record = *records; sdp_tmp_record != NULL; sdp_tmp_record = sdp_tmp_record->next) { \
        if(sdp_tmp_record->next != NULL && sdp_tmp_record->next == record) { sdp_tmp_record->next = record->next; break; } \
    } \
    record->next = NULL; \
} while(0)