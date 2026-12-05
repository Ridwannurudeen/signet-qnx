#include <errno.h>
#include <pthread.h>
#include <string.h>

#include <qvm/guest.h>
#include <qvm/log.h>
#include <qvm/vdev-core.h>

#include "backend.h"
#include "tis-device.h"
#include "tis-worker.h"

struct device {
    struct tis_worker worker;
    bool configured;
    bool started;
};

static int control(vdev_t *vdev, vdev_ctrl_options_t ctrl, const char *arg) {
    struct device *dev = vdev->v_device;
    switch (ctrl) {
    case VDEV_CTRL_OPTIONS_START:
        memset(dev, 0, sizeof(*dev));
        dev->worker.backend.fd = -1;
        vdev->v_block.qst_type = QST_MEMORY;
        vdev->v_block.location = QSL_NO_LOCATION;
        vdev->v_block.length = TPM_LOCALITY_SIZE;
        break;
    case VDEV_CTRL_FIRST_OPTIDX:
        if (dev->configured || tpm_backend_configure(&dev->worker.backend, arg) != 0) {
            qvm_fatal(QLS_CNF, "tpm-tis: specify one backend as IPv4:port or unix:/path");
        }
        dev->configured = true;
        break;
    case VDEV_CTRL_OPTIONS_END:
        if (!dev->configured || vdev->v_block.location == QSL_NO_LOCATION ||
            vdev->v_block.location % TPM_LOCALITY_SIZE != 0 ||
            vdev->v_block.length != TPM_LOCALITY_SIZE) {
            qvm_fatal(QLS_CNF, "tpm-tis: backend and one page-aligned MMIO location are required");
        }
        break;
    case VDEV_CTRL_GUEST_CONFIGURED:
        int err = tis_worker_start(&dev->worker, &vdev->v_mtx);
        if (err != 0) {
            qvm_fatal(QLS_QVM, "tpm-tis: worker start failed: %s", strerror(err));
        }
        dev->started = true;
        break;
    case VDEV_CTRL_GUEST_STARTING:
        /* Begin guest execution with cleared locality and FIFO state. */
        if (dev->started) {
            return tis_worker_reset(&dev->worker);
        }
        break;
    case VDEV_CTRL_TERMINATE:
        if (dev->started) {
            int err = tis_worker_stop(&dev->worker);
            if (err != 0) {
                return err;
            }
            dev->started = false;
        }
        break;
    }
    return EOK;
}

static vdev_ref_status_t access_register(vdev_t *vdev, const struct qvm_state_block *mmio,
                                         const struct qvm_state_block *operand, struct guest_cpu *cpu,
                                         bool write_access) {
    struct device *dev = vdev->v_device;
    uint64_t width = mmio->length;
    uint64_t offset = mmio->location - vdev->v_block.location;
    if ((width != 1 && width != 2 && width != 4) || offset > TPM_LOCALITY_SIZE - width ||
        (offset & 3u) + width > 4) {
        return VRS_BUS_ERROR;
    }

    int err = pthread_mutex_lock(&vdev->v_mtx);
    if (err != 0) {
        return guest_cpu_to_vrs(err);
    }
    uint32_t value = 0;
    if (write_access) {
        err = guest_cpu_read(cpu, GXF_NONE, operand, 1, &value, width);
        if (err == EOK) {
            enum tis_action action = tis_write(&dev->worker.tis, offset, width, value);
            tis_worker_notify(&dev->worker, action);
        }
    } else {
        value = tis_read(&dev->worker.tis, offset, width);
        err = guest_cpu_write(cpu, GXF_NONE, operand, 1, &value, width);
        if (err == EOK) {
            tis_read_done(&dev->worker.tis, offset, width);
        }
    }
    int unlock_err = pthread_mutex_unlock(&vdev->v_mtx);
    if (unlock_err != 0) {
        qvm_fatal(QLS_QVM, "tpm-tis: mutex unlock failed: %s", strerror(unlock_err));
    }
    return err == EOK ? VRS_NORMAL : guest_cpu_to_vrs(err);
}

static vdev_ref_status_t read_register(vdev_t *vdev, unsigned cookie, const struct qvm_state_block *mmio,
                                       const struct qvm_state_block *operand, struct guest_cpu *cpu) {
    (void)cookie;
    return access_register(vdev, mmio, operand, cpu, false);
}

static vdev_ref_status_t write_register(vdev_t *vdev, unsigned cookie, const struct qvm_state_block *mmio,
                                        const struct qvm_state_block *operand, struct guest_cpu *cpu) {
    (void)cookie;
    return access_register(vdev, mmio, operand, cpu, true);
}

__attribute__((constructor)) static void register_device(void) {
    static const char *const options[] = {"backend", NULL};
    static struct vdev_factory factory = {
        .control = control,
        .vread = read_register,
        .vwrite = write_register,
        .option_list = options,
        .factory_flags = VFF_VDEV_MEM | VFF_INTR_NO | VFF_MUTEX,
        .acc_sizes = (1u << 1) | (1u << 2) | (1u << 4),
        .extra_space = sizeof(struct device),
    };
    vdev_register_factory(&factory, QVM_VDEV_ABI);
}
