from pathlib import Path
import difflib
import re
import sys

ROOT = Path.home() / "kernel-source/cactus"
BASE = "drivers/misc/mediatek/gpu/gpu_rgx/m1.11ED5425693/services/system/rgx_mtk/mt6765"
C = ROOT / BASE / "mtk_mfgsys.c"
H = ROOT / BASE / "mtk_mfgsys.h"
PATCH = Path.home() / "kernel-source/patcher/mt6765-gpu-warning-cleanup.patch"

def replace_once(source, old, new, description):
    count = source.count(old)
    if count != 1:
        raise RuntimeError(
            f"{description}: expected 1 match, found {count}"
        )
    return source.replace(old, new, 1)

def remove_function(source, signature, description):
    pattern = re.compile(
        r"(?ms)^" + re.escape(signature) + r"\n\{.*?^\}\n"
    )
    source, count = pattern.subn("", source, count=1)
    if count != 1:
        raise RuntimeError(
            f"{description}: expected 1 function, found {count}"
        )
    return source

original_c = C.read_text()
original_h = H.read_text()
new_c = original_c
new_h = original_h

# 1. Legacy-only globals. Keep g_bExit available.
new_c = replace_once(
    new_c,
    "static IMG_HANDLE g_RGXutilUser;\n"
    "static IMG_HANDLE g_hDVFSTimer;\n"
    "static POS_LOCK ghDVFSTimerLock;\n"
    "static POS_LOCK ghDVFSLock;\n",
    "static IMG_HANDLE g_RGXutilUser;\n"
    "#ifndef ENABLE_COMMON_DVFS\n"
    "static IMG_HANDLE g_hDVFSTimer;\n"
    "static POS_LOCK ghDVFSTimerLock;\n"
    "static POS_LOCK ghDVFSLock;\n"
    "#endif\n",
    "legacy timer/lock globals"
)

new_c = replace_once(
    new_c,
    "static IMG_BOOL g_bTimerEnable = IMG_FALSE;\n"
    "static IMG_BOOL g_bExit = IMG_TRUE;\n"
    "static IMG_INT32 g_iSkipCount;\n"
    "static IMG_UINT32 g_sys_dvfs_time_ms;\n",
    "static IMG_BOOL g_bExit = IMG_TRUE;\n"
    "#ifndef ENABLE_COMMON_DVFS\n"
    "static IMG_BOOL g_bTimerEnable = IMG_FALSE;\n"
    "static IMG_INT32 g_iSkipCount;\n"
    "static IMG_UINT32 g_sys_dvfs_time_ms;\n"
    "#endif\n",
    "legacy DVFS state globals"
)

# 2. Remove unused static functions.
new_c = remove_function(
    new_c,
    "static IMG_UINT32 MTKGetRGXDevIdx(void)",
    "MTKGetRGXDevIdx"
)

new_c = remove_function(
    new_c,
    "static void MTKEnableMfgMtcmos0(void)",
    "MTKEnableMfgMtcmos0"
)

new_c = remove_function(
    new_c,
    "static void MTKFDVFSCommitFreqIdx(unsigned long ui32NewFreqID,\n"
    "\t\tGED_FDVFS_COMMIT_TYPE eCommitType, int *pbCommited)",
    "MTKFDVFSCommitFreqIdx"
)

# 3. Both callbacks belong exclusively to legacy DVFS.
new_c = replace_once(
    new_c,
    "static void MTKFreqInputBoostCB(unsigned int ui32BoostFreqID)\n",
    "#ifndef ENABLE_COMMON_DVFS\n"
    "static void MTKFreqInputBoostCB(unsigned int ui32BoostFreqID)\n",
    "legacy callbacks opening guard"
)

new_c = replace_once(
    new_c,
    "\tOSLockRelease(ghDVFSLock);\n"
    "}\n"
    "#endif /* ifdef MTK_GPU_DVFS */",
    "\tOSLockRelease(ghDVFSLock);\n"
    "}\n"
    "#endif /* !ENABLE_COMMON_DVFS */\n"
    "#endif /* ifdef MTK_GPU_DVFS */",
    "legacy callbacks closing guard"
)

# 4. Legacy policy and timer callback.
new_c = replace_once(
    new_c,
    "static IMG_BOOL MTKGpuDVFSPolicy(IMG_UINT32 ui32GPULoading,\n",
    "#ifndef ENABLE_COMMON_DVFS\n"
    "static IMG_BOOL MTKGpuDVFSPolicy(IMG_UINT32 ui32GPULoading,\n",
    "legacy policy opening guard"
)

new_c = replace_once(
    new_c,
    "\n#endif\n\nstatic bool MTKCheckDeviceInit(void)",
    "\n#endif /* !ENABLE_COMMON_DVFS */\n"
    "#endif /* MTK_GPU_DVFS */\n\n"
    "static bool MTKCheckDeviceInit(void)",
    "legacy policy closing guard"
)

# 5. Legacy helper function block.
new_c = replace_once(
    new_c,
    "#ifdef MTK_GPU_DVFS\n"
    "static void MTKBoostGpuFreq(void)",
    "#ifdef MTK_GPU_DVFS\n"
    "#ifndef ENABLE_COMMON_DVFS\n"
    "static void MTKBoostGpuFreq(void)",
    "legacy helper opening guard"
)

new_c = replace_once(
    new_c,
    "static IMG_UINT32 MTKGetPowerIndex(void)\n"
    "{\n"
    "\treturn gpu_power;\n"
    "}\n"
    "#endif /* #ifdef MTK_GPU_DVFS */",
    "static IMG_UINT32 MTKGetPowerIndex(void)\n"
    "{\n"
    "\treturn gpu_power;\n"
    "}\n"
    "#endif /* !ENABLE_COMMON_DVFS */\n"
    "#endif /* #ifdef MTK_GPU_DVFS */",
    "legacy helper closing guard"
)

# 6. MTKFakeGpuLoading is only used by Common DVFS + PDVFS.
new_c = replace_once(
    new_c,
    "static void MTKFakeGpuLoading(unsigned int *pui32Loading,\n",
    "#if defined(MTK_GPU_DVFS) && defined(ENABLE_COMMON_DVFS) && defined(SUPPORT_PDVFS)\n"
    "static void MTKFakeGpuLoading(unsigned int *pui32Loading,\n",
    "fake loading opening guard"
)

new_c = replace_once(
    new_c,
    "\t*pui32Idle = 0;\n"
    "}\n\n"
    "void mtk_fdvfs_update_cur_freq",
    "\t*pui32Idle = 0;\n"
    "}\n"
    "#endif\n\n"
    "void mtk_fdvfs_update_cur_freq",
    "fake loading closing guard"
)

# 7. Init: remove unused i, move error into legacy branch.
new_c = replace_once(
    new_c,
    "PVRSRV_ERROR MTKMFGSystemInit(void)\n"
    "{\n"
    "\tint i;\n"
    "\tPVRSRV_ERROR error;\n",
    "PVRSRV_ERROR MTKMFGSystemInit(void)\n"
    "{\n",
    "unused init locals"
)

new_c = replace_once(
    new_c,
    "#ifndef ENABLE_COMMON_DVFS\n"
    "\terror = OSLockCreate(&ghDVFSLock);",
    "#ifndef ENABLE_COMMON_DVFS\n"
    "\tPVRSRV_ERROR error;\n"
    "\terror = OSLockCreate(&ghDVFSLock);",
    "legacy init error declaration"
)

new_c = replace_once(
    new_c,
    "\nERROR:\n"
    "\tMTKMFGSystemDeInit();\n\n"
    "\treturn PVRSRV_ERROR_INIT_FAILURE;\n"
    "}\n",
    "\n#ifndef ENABLE_COMMON_DVFS\n"
    "ERROR:\n"
    "\tMTKMFGSystemDeInit();\n\n"
    "\treturn PVRSRV_ERROR_INIT_FAILURE;\n"
    "#endif\n"
    "}\n",
    "legacy init error label"
)

# 8. Async init functions are only needed for module builds.
new_c = replace_once(
    new_c,
    "#if defined(MODULE)\n"
    "int mtk_mfg_async_init(void)\n"
    "#else\n"
    "static int __init mtk_mfg_async_init(void)\n"
    "#endif\n"
    "{\n"
    "\treturn 0;\n"
    "}\n\n\n"
    "#if defined(MODULE)\n"
    "int mtk_mfg_2d_init(void)\n"
    "#else\n"
    "static int __init mtk_mfg_2d_init(void)\n"
    "#endif\n"
    "{\n"
    "\treturn 0;\n"
    "}\n",
    "#if defined(MODULE)\n"
    "int mtk_mfg_async_init(void)\n"
    "{\n"
    "\treturn 0;\n"
    "}\n\n"
    "int mtk_mfg_2d_init(void)\n"
    "{\n"
    "\treturn 0;\n"
    "}\n"
    "#endif\n",
    "module-only async init functions"
)

# 9. Add missing public prototypes.
new_h = replace_once(
    new_h,
    "int MTKRGXDeviceDeInit(PVRSRV_DEVICE_CONFIG *psDevConfig);\n",
    "int MTKRGXDeviceDeInit(PVRSRV_DEVICE_CONFIG *psDevConfig);\n"
    "\n"
    "unsigned int MTKCommitFreqForPVR(unsigned long ui32NewFreq);\n"
    "unsigned int MTKGetCustomBoostGpuFreq(void);\n"
    "unsigned int MTKGetCustomUpBoundGpuFreq(void);\n"
    "void mtk_fdvfs_update_cur_freq(int ui32GPUFreq);\n"
    "void MTKSaveFrame(const char func_name[]);\n",
    "public function prototypes"
)

diff = []
for old, new, path in (
    (original_h, new_h, H),
    (original_c, new_c, C),
):
    if old == new:
        continue
    diff.extend(difflib.unified_diff(
        old.splitlines(keepends=True),
        new.splitlines(keepends=True),
        fromfile="a/" + str(path.relative_to(ROOT)),
        tofile="b/" + str(path.relative_to(ROOT)),
        n=3,
    ))

if not diff:
    raise RuntimeError("No changes generated; source may already be patched.")

PATCH.parent.mkdir(parents=True, exist_ok=True)
PATCH.write_text("".join(diff))

print(f"[OK] Patch generated: {PATCH}")
print(f"[OK] Changed files: {sum(1 for a, b in ((original_h, new_h), (original_c, new_c)) if a != b)}")
