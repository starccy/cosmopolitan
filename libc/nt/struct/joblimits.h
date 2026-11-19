#ifndef COSMOPOLITAN_LIBC_NT_STRUCT_JOBLIMITS_H_
#define COSMOPOLITAN_LIBC_NT_STRUCT_JOBLIMITS_H_
#include "libc/nt/struct/iocounters.h"

struct NtJobObjectBasicLimitInformation {
  int64_t PerProcessUserTimeLimit;
  int64_t PerJobUserTimeLimit;
  uint32_t LimitFlags;
  size_t MinimumWorkingSetSize;
  size_t MaximumWorkingSetSize;
  uint32_t ActiveProcessLimit;
  uintptr_t Affinity;
  uint32_t PriorityClass;
  uint32_t SchedulingClass;
};

struct NtJobObjectExtendedLimitInformation {
  struct NtJobObjectBasicLimitInformation BasicLimitInformation;
  struct NtIoCounters IoInfo;
  size_t ProcessMemoryLimit;
  size_t JobMemoryLimit;
  size_t PeakProcessMemoryUsed;
  size_t PeakJobMemoryUsed;
};

#endif /* COSMOPOLITAN_LIBC_NT_STRUCT_JOBLIMITS_H_ */
