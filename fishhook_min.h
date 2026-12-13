// fishhook_min.h — rebind symbol C trong 1 process đã load (không cần jailbreak/substrate)
#ifndef FISHHOOK_MIN_H
#define FISHHOOK_MIN_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Đổi địa chỉ của symbol (vd "sysctlbyname", "uname", "sysctl") trong mọi image
 * đang map trong process sang `replacement`.
 * Trả về 1 nếu tìm thấy ít nhất 1 chỗ và đã patch, 0 nếu không.
 * `original` (nếu khác NULL) nhận con trỏ hàm gốc để gọi lại.
 */
int fh_rebind_symbol(const char *symbol, void *replacement, void **original);

#ifdef __cplusplus
}
#endif

#endif
