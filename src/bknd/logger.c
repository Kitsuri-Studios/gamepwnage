/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include <logger.h>
#include <stdarg.h>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

FILE *gpwn_flog = 0;

int gpwn_set_log_file(char *file) {
	// open path for append and make it the active log sink
	if(!file || !*file)
		return 0;
	FILE *f = fopen(file, "a");
	if (!f)
		return 0;
	if (gpwn_flog && gpwn_flog != stderr && gpwn_flog != stdout)
		fclose(gpwn_flog);
	gpwn_flog = f;
	return 1;
}


void gpwn_log(const char *fmt, ...) {
	// GPWN_LOG is a no-op unless GPWN_LOGGING / GPWN_DEBUG / logger.h
	va_list ap;
	va_start(ap, fmt);
	// prefer user file when set otherwise logcat or stderr
	if(gpwn_flog) {
		vfprintf(gpwn_flog, fmt, ap);
	} else {
#if defined(__ANDROID__)
		__android_log_vprint(ANDROID_LOG_DEBUG, "gamepwnage", fmt, ap);
#else
		vfprintf(stderr, fmt, ap);
#endif
	}
	va_end(ap);
}
