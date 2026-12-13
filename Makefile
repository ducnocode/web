// Makefile cho Theos — build ra .deb (máy jailbreak) và .dylib (để chèn IPA)
export TARGET = iphone:clang:latest:13.0
export ARCHS = arm64
export PACKAGE_VERSION = 1.0.0

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = DeviceSpoof
DeviceSpoof_FILES = DeviceSpoof.m fishhook_min.c
DeviceSpoof_CFLAGS = -fobjc-arc -O2 -Wall -Wno-unused-function -Wno-deprecated-declarations
DeviceSpoof_FRAMEWORKS = Foundation UIKit
DeviceSpoof_LDFLAGS = -undefined dynamic_lookup
DeviceSpoof_INSTALL_PATH = /Library/MobileSubstrate/DynamicLibraries

include $(THEOS_MAKE_PATH)/tweak.mk

after-install::
	install.exec "killall -9 TikTok || true"
