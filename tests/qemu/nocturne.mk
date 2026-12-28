# Used from an OP-TEE qemu_v8 "build" directory by run.sh. Reuses OP-TEE's own
# QEMU command line and adds one shared folder.
include qemu_v8.mk

.PHONY: nocturne-boot
nocturne-boot:
	ln -sf $(ROOT)/out-br/images/rootfs.cpio.gz $(BINARIES_PATH)/
	cd $(BINARIES_PATH) && \
		export QEMU="$(QEMU_BIN)" && \
		export QEMU_ARGS="$(QEMU_CHECK_ARGS) -fsdev local,id=noct0,path=$(NOCT_SHARE),security_model=none -device virtio-9p-device,fsdev=noct0,mount_tag=nocturne" && \
		expect $(NOCT_ROOT)/tests/qemu/boot.exp
