# Build with the OP-TEE TA dev kit, e.g. from an OP-TEE build tree:
#   make -C tee/ta CROSS_COMPILE=aarch64-linux-gnu- \
#        TA_DEV_KIT_DIR=$(OPTEE_OS)/out/arm/export-ta_arm64 PLATFORM=vexpress-qemu_armv8a
# Output: 4d3af643-48b4-4f08-bf8e-6e213831330b.ta (signed with the TA signing key
# configured in the dev kit; replace the default key for any real deployment).

BINARY = 4d3af643-48b4-4f08-bf8e-6e213831330b

# Development boards without RPMB: make ... CFLAGS_NOCT=-DNOCT_STORAGE=TEE_STORAGE_PRIVATE_REE
CFLAGS += $(CFLAGS_NOCT)

-include $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk

ifeq ($(wildcard $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk), )
clean:
	@echo 'Note: TA_DEV_KIT_DIR not set; nothing to clean'
all:
	@echo 'Error: set TA_DEV_KIT_DIR to an OP-TEE export-ta_<arch> directory' && false
endif
