/*
 * i.MX95 key driver: EdgeLock Enclave "Get Info" through the NXP se_ctrl
 * misc device (linux-imx drivers/firmware/imx/se_ctrl.c).
 *
 * The Get Info response contains the fused OEM SRK hash and the OEM PQC
 * SRK hash, in the same word layout as the fuses.
 * The revocation fuses are not part of it.
 */

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* linux-imx uapi header, supplied by the BSP */
#include <linux/se_ioctl.h>

#include "key.h"
#include "log.h"
#include "util.h"

#include "imx-ahab.h"

const char *key_driver_name = "ele";
const char *key_default_source = "/dev/hsm0_ch0";

/*
 * ELE firmware messages (ELE API, see linux-imx drivers/firmware/imx/se_ctrl.h
 * and ele_base_msg.h). These are not part of the kernel uapi.
 */
struct ele_msg_hdr_t {
	uint8_t ver;
	uint8_t size;		/* message size in 32-bit words */
	uint8_t command;
	uint8_t tag;
} __attribute__((packed));

#define ELE_MSG_WORDS(msg)	(sizeof(msg) / sizeof(uint32_t))
#define ELE_RSP_STATUS_MASK	0xff

#define ELE_GET_INFO_REQ	0xDA

struct ele_get_info_req_t {
	struct ele_msg_hdr_t hdr;
	uint32_t addr_hi;
	uint32_t addr_lo;
	uint32_t size;
};

struct ele_get_info_rsp_t {
	struct ele_msg_hdr_t hdr;
	uint32_t status;
};

/* Get Info response buffer (struct ele_dev_info_t) */
struct ele_dev_info_t {
	uint8_t cmd;
	uint8_t ver;
	uint16_t length;
	uint16_t soc_id;
	uint16_t soc_rev;
	uint16_t lmda_val;
	uint8_t ssm_state;
	uint8_t dev_atts_api_ver;
	uint8_t uid[16];
	uint8_t sha_rom_patch[32];
	uint8_t sha_fw[32];
	uint8_t oem_srkh[64];
	uint8_t trng_state;
	uint8_t csal_state;
	uint8_t imem_state;
	uint8_t reserved2;
	uint8_t oem_pqc_srkh[64];
	uint8_t reserved3[32];
} __attribute__((packed));

/* linux-imx ele_base_msg.h: ELE_GET_INFO_BUFF_SZ = sizeof(struct ele_dev_info) */
_Static_assert(sizeof(struct ele_dev_info_t) == 256,
	       "Get Info buffer layout differs from linux-imx struct ele_dev_info");
_Static_assert(sizeof(((struct ele_dev_info_t *)0)->oem_srkh) <= KEY_MAX_LEN,
	       "OEM SRK hash does not fit in a key slot");
_Static_assert(sizeof(((struct ele_dev_info_t *)0)->oem_pqc_srkh) <= KEY_MAX_LEN,
	       "OEM PQC SRK hash does not fit in a key slot");

static int ele_get_info(int fd, struct ele_dev_info_t *info)
{
	struct se_ioctl_get_if_info mu = { 0 };
	struct se_ioctl_setup_iobuf io = { 0 };
	struct se_ioctl_cmd_snd_rcv_rsp_info msg = { 0 };
	struct ele_get_info_req_t req = { 0 };
	struct ele_get_info_rsp_t rsp = { 0 };

	if (ioctl(fd, SE_IOCTL_GET_MU_INFO, &mu) < 0) {
		error("ELE: get MU info failed: %s", strerror(errno));
		return -1;
	}

	io.user_buf = info;
	io.length = sizeof(*info);
	io.flags = SE_IO_BUF_FLAGS_IS_OUTPUT;
	if (ioctl(fd, SE_IOCTL_SETUP_IOBUF, &io) < 0) {
		error("ELE: setup output buffer failed: %s", strerror(errno));
		return -1;
	}

	req.hdr.ver = mu.base_api_ver;
	req.hdr.size = ELE_MSG_WORDS(req);
	req.hdr.command = ELE_GET_INFO_REQ;
	req.hdr.tag = mu.cmd_tag;
	req.addr_hi = (uint32_t)(io.ele_addr >> 32);
	req.addr_lo = (uint32_t)io.ele_addr;
	req.size = sizeof(*info);

	msg.tx_buf = (uint32_t *)&req;
	msg.tx_buf_sz = sizeof(req);
	msg.rx_buf = (uint32_t *)&rsp;
	msg.rx_buf_sz = sizeof(rsp);
	if (ioctl(fd, SE_IOCTL_CMD_SEND_RCV_RSP, &msg) < 0) {
		error("ELE: Get Info failed: %s", strerror(errno));
		return -1;
	}

	if (rsp.hdr.tag != mu.rsp_tag || rsp.hdr.command != ELE_GET_INFO_REQ) {
		error("ELE: unexpected Get Info response (tag 0x%02x, command 0x%02x)",
		      rsp.hdr.tag, rsp.hdr.command);
		return -1;
	}
	if ((rsp.status & ELE_RSP_STATUS_MASK) != mu.success_tag) {
		error("ELE: Get Info returned status 0x%08x", rsp.status);
		return -1;
	}

	return 0;
}

static void set_slot(struct key_slot_t *slot, const uint8_t *data, size_t len)
{
	memcpy(slot->data, data, len);
	slot->len = len;
}

int key_read(struct key_t *key, const char *source)
{
	struct ele_dev_info_t info = { 0 };
	int ret;
	int fd;

	fd = open(source, O_RDWR);
	if (fd < 0) {
		error("Failed to open %s: %s", source, strerror(errno));
		return -1;
	}

	ret = ele_get_info(fd, &info);
	close(fd);
	if (ret)
		return -1;

	/*
	 * Neither linux-imx nor the ELE API documents what 'length' counts or
	 * which values 'cmd'/'ver' take, so they are only logged. A field the
	 * firmware didn't fill stays zero (info is zeroed) and key_match()
	 * rejects an all-zero hash: an incomplete response fails closed.
	 */
	debug("ELE Get Info: cmd 0x%02x, ver 0x%02x, length %u, soc 0x%04x rev 0x%04x",
	      info.cmd, info.ver, le16toh(info.length), le16toh(info.soc_id),
	      le16toh(info.soc_rev));

	set_slot(&key->slot[AHAB_KEY_SRKH], info.oem_srkh, sizeof(info.oem_srkh));
	set_slot(&key->slot[AHAB_KEY_PQC_SRKH], info.oem_pqc_srkh, sizeof(info.oem_pqc_srkh));

	/* Get Info doesn't report revoked SRKs */
	key->revoked_valid = false;
	return 0;
}
