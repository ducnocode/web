// deviceconfig.h — cấu hình máy muốn giả
// Sửa mấy dòng dưới đây, build lại là xong. Không cần sửa file khác.

#ifndef DEVICECONFIG_H
#define DEVICECONFIG_H

// ============================================================
// 1) MÃ MÁY (hw.machine) — đây là thứ TikTok đọc để hiện tên máy
//    iPhone11,2 / 11,4 / 11,6 / 11,8 = iPhone XS / XS Max / XR
//    iPhone12,1 = iPhone 11      iPhone12,3 = 11 Pro     iPhone12,5 = 11 Pro Max
//    iPhone13,x = 12 series      iPhone14,x = 13 series  iPhone15,x = 14 series
//    iPhone16,x = 15 series      iPhone17,x = 16 series  iPhone18,x = 17 series
//    iPhone19,1 = 18   iPhone19,2 = 18 Plus   iPhone19,3 = 18 Pro   iPhone19,4 = 18 Pro Max
//    (dòng 19 chỉ là quy ước đặt tên — đổi đúng mã máy thật của bản bạn muốn giả)
// ============================================================
#define CFG_FAKE_MACHINE        "iPhone19,4"

// Board id (hw.model). Để "" nếu không muốn giả.
#define CFG_FAKE_HW_MODEL       "D94AP"

// Tên máy hiển thị (UDIDevice.name / Settings > General > About > Name)
#define CFG_FAKE_DEVICE_NAME    "iPhone"

// Tên sản phẩm đầy đủ (dùng cho các category platformString nếu app có)
#define CFG_FAKE_PRODUCT_NAME   "iPhone 18 Pro Max"

// ============================================================
// 2) THÔNG SỐ PHẦN CỨNG — phải khớp với máy bạn giả, lệch là bị flag
// ============================================================
#define CFG_FAKE_RAM_BYTES      (8589934592ULL)   // 8 GB  (iPhone 11 thật = 4 GB)
#define CFG_FAKE_NCPU           6                 // số core báo ra
#define CFG_FAKE_SCREEN_W       1320.0            // nativeBounds rộng (px)
#define CFG_FAKE_SCREEN_H       2868.0            // nativeBounds cao (px)
#define CFG_FAKE_SCREEN_SCALE   3.0               // nativeScale

// Nền tảng phần cứng (MobileGestalt HardwarePlatform), vd t8030 = A13, t8140 = A18 Pro.
// Để "" nếu không chắc — giả sai còn tệ hơn không giả.
#define CFG_FAKE_HW_PLATFORM    ""

// iOS version giả. Để "" = giữ version thật của máy.
// (iPhone 11 chạy được iOS 18 nên thường KHÔNG cần giả cái này)
#define CFG_FAKE_OSVERSION      ""

// ============================================================
// 3) CHỐNG BỊ PHÁT HIỆN
// ============================================================
// 1 = bật bypass check jailbreak / hook thường gặp (khuyến nghị)
#define CFG_ANTI_JAILBREAK      1

// 1 = in log ra Console để debug (tắt khi dùng thật)
#define CFG_LOG                 0

#endif
