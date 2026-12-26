#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/WindowsKernelPatchLib.h>
#include "../../../../../Silicon/Silicium/SiliciumPkg/Library/KernelErrataPatcherLib/KernelErrataPatcherLib.h"

extern UINT8 HummerAmuPatchStart[];
extern UINT8 HummerAmuPatchEnd[];

#define ERRATA_ACTLR_MRS_MASK  0xFFFFFFE0U
#define ERRATA_ACTLR_MRS       0xD5381020U
#define ERRATA_ACTLR_MSR       0xD5181020U
#define ERRATA_MOV_ZERO        0xD2800000U
#define ERRATA_NOP             0xD503201FU
#define ERRATA_AMCNT_MRS       0xD53BD2A8U
#define ERRATA_MOV_X8_ZERO     0xD2800008U
#define ERRATA_PSCI_X6         0xD2800003180002D5ULL
#define ERRATA_PSCI_X7         0xD2800002D2800003ULL
#define ERRATA_PSCI_X9         0xD2800001D2800002ULL
#define ERRATA_PSCI_X10        0x18000240D2800001ULL
#define ERRATA_PSCI_X10_MASK   0xFFFFFF7FFFFFFFFFULL

STATIC UINT32 mErrActlr;
STATIC UINT32 mErrAmcnt;
STATIC UINT32 mErrPsci;

STATIC VOID
PatchErrInsns (
  IN UINT8 *Start,
  IN UINT8 *End
  )
{
  UINT8  *Ptr;
  UINT32 Insn;
  UINT32 Replacement;

  for (Ptr = Start; Ptr + sizeof (UINT32) <= End; Ptr += sizeof (UINT32)) {
    Insn = *(volatile UINT32 *)Ptr;
    if ((Insn & ERRATA_ACTLR_MRS_MASK) == ERRATA_ACTLR_MRS) {
      Replacement = ERRATA_MOV_ZERO | (Insn & 0x1F);
      mErrActlr++;
    } else if ((Insn & ERRATA_ACTLR_MRS_MASK) == ERRATA_ACTLR_MSR) {
      Replacement = ERRATA_NOP;
      mErrActlr++;
    } else if (Insn == ERRATA_AMCNT_MRS) {
      Replacement = ERRATA_MOV_X8_ZERO;
      mErrAmcnt++;
    } else {
      continue;
    }
    *(volatile UINT32 *)Ptr = Replacement;
  }
}

STATIC VOID
PatchPsciMemProtect (
  IN UINT8 *Start,
  IN UINT8 *End
  )
{
  UINT8  *Ptr;
  UINT64 Word;

  for (Ptr = Start; Ptr + 2 * sizeof (UINT64) <= End; Ptr += sizeof (UINT32)) {
    Word = *(volatile UINT64 *)Ptr;
    if (Word == ERRATA_PSCI_X6) {
      if ((*(volatile UINT64 *)(Ptr + 8) == ERRATA_PSCI_X9) && (Ptr - 32 >= Start)) {
        *(volatile UINT32 *)(Ptr - 32) = 0xD65F03C0U;
        mErrPsci++;
      }
    } else if (Word == ERRATA_PSCI_X7) {
      UINT64 Next = *(volatile UINT64 *)(Ptr + 8) & ERRATA_PSCI_X10_MASK;
      if ((Next == ERRATA_PSCI_X10) && (Ptr - 28 >= Start)) {
        *(volatile UINT32 *)(Ptr - 28) = 0xD65F03C0U;
        mErrPsci++;
      }
    }
  }
}

STATIC VOID
PatchPeImage (
  IN UINT8 *Base,
  IN UINT8 *Limit
  )
{
  UINT32 Lfanew;
  UINT16 Machine;
  UINT16 NumSec;
  UINT16 OptSize;
  UINT8  *Opt;
  UINT8  *Sec;
  UINT8  *ImgEnd;
  UINT32 SizeOfImage;
  UINT16 Index;
  UINT32 *A1;
  UINT32 *A2;

  if ((UINTN)(Limit - Base) < 0x40) {
    return;
  }
  if (*(UINT16 *)Base != 0x5A4D) {
    return;
  }
  Lfanew = *(UINT32 *)(Base + 0x3C);
  if ((Lfanew < 0x40) || (Lfanew > 0x1000) || (Base + Lfanew + 24 > Limit)) {
    return;
  }
  if (*(UINT32 *)(Base + Lfanew) != 0x00004550U) {
    return;
  }
  Machine = *(UINT16 *)(Base + Lfanew + 4);
  NumSec  = *(UINT16 *)(Base + Lfanew + 6);
  OptSize = *(UINT16 *)(Base + Lfanew + 20);
  if ((Machine != 0xAA64U) || NumSec == 0 || NumSec > 96) {
    return;
  }
  Opt = Base + Lfanew + 24;
  if (((UINTN)(Opt - Base) + OptSize) > (UINTN)(Limit - Base) || OptSize < 0x70) {
    return;
  }
  if (*(UINT16 *)Opt != 0x20BU) {
    return;
  }
  SizeOfImage = *(UINT32 *)(Opt + 56);
  ImgEnd = Base + SizeOfImage;
  if (ImgEnd > Limit) {
    ImgEnd = Limit;
  }
  Sec = Opt + OptSize;
  for (Index = 0; Index < NumSec; Index++, Sec += 40) {
    UINT32 VirtualSize = *(UINT32 *)(Sec + 8);
    UINT32 VirtualAddr = *(UINT32 *)(Sec + 12);
    UINT32 RawSize     = *(UINT32 *)(Sec + 16);
    UINT32 Chars       = *(UINT32 *)(Sec + 36);
    UINTN  Length;
    UINT8  *Start;
    UINT8  *End;

    if ((Chars & 0x20000000U) == 0) {
      continue;
    }
    Length = VirtualSize ? VirtualSize : RawSize;
    if (Length == 0) {
      continue;
    }
    Start = Base + VirtualAddr;
    End   = Start + Length;
    if ((Start >= ImgEnd) || (Start < Base)) {
      continue;
    }
    if (End > ImgEnd) {
      End = ImgEnd;
    }
    PatchErrInsns (Start, End);
    PatchPsciMemProtect (Start, End);
    WriteBackInvalidateDataCacheRange (Start, (UINTN)(End - Start));
    InvalidateInstructionCacheRange (Start, (UINTN)(End - Start));
  }
  //
  // ntoskrnl AMU branches, old layout (winload/kernel 10.0.26100.6584):
  //   cbz w8 -> b, tbz w8,#8 -> b
  //
  if ((UINTN)(ImgEnd - Base) > 0x49E7A4) {
    A1 = (UINT32 *)(Base + 0x48C0F4);
    A2 = (UINT32 *)(Base + 0x49E7A0);
    if ((*A1 == 0x340000C8U) && (*A2 == 0x36400088U)) {
      *A1 = 0x14000006U;
      *A2 = 0x14000004U;
      WriteBackInvalidateDataCacheRange (A1, 4);
      InvalidateInstructionCacheRange (A1, 4);
      WriteBackInvalidateDataCacheRange (A2, 4);
      InvalidateInstructionCacheRange (A2, 4);
    }
  }
}

STATIC VOID
PatchLoadedImages (
  IN EFI_MEMORY_DESCRIPTOR *Map,
  IN UINTN                 MapSize,
  IN UINTN                 Stride
  )
{
  UINTN Offset;

  for (Offset = 0; Offset + Stride <= MapSize; Offset += Stride) {
    EFI_MEMORY_DESCRIPTOR *Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
    UINT8                 *Start = (UINT8 *)(UINTN)Desc->PhysicalStart;
    UINT8                 *End   = Start + EFI_PAGES_TO_SIZE (Desc->NumberOfPages);

    if (Desc->Type == EfiLoaderCode) {
      PatchErrInsns (Start, End);
      PatchPsciMemProtect (Start, End);
      WriteBackInvalidateDataCacheRange (Start, (UINTN)(End - Start));
      InvalidateInstructionCacheRange (Start, (UINTN)(End - Start));
    } else if ((Desc->Type == EfiLoaderData) ||
               (Desc->Type == EfiBootServicesCode) ||
               (Desc->Type == EfiBootServicesData))
    {
      UINT8 *Ptr;
      for (Ptr = Start; Ptr + 0x1000 <= End; Ptr += 0x1000) {
        if (*(UINT16 *)Ptr != 0x5A4D) {
          continue;
        }
        PatchPeImage (Ptr, End);
      }
    }
  }
}

STATIC EFI_EXIT_BOOT_SERVICES mExitBootServices;
STATIC UINT64 mMemoryMap[8192];

STATIC EFI_STATUS EFIAPI
ExitWindowsBootServices (
  IN EFI_HANDLE ImageHandle,
  IN UINTN MapKey
  )
{
  EFI_MEMORY_DESCRIPTOR *Descriptor;
  EFI_STATUS Status;
  UINTN Size = sizeof (mMemoryMap);
  UINTN Key;
  UINTN Stride;
  UINTN Offset;
  UINT32 Version;

  Status = gBS->GetMemoryMap (&Size, (EFI_MEMORY_DESCRIPTOR *)mMemoryMap,
    &Key, &Stride, &Version);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  PatchLoadedImages ((EFI_MEMORY_DESCRIPTOR *)mMemoryMap, Size, Stride);
  for (Offset = 0; Offset < Size; Offset += Stride) {
    Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)mMemoryMap + Offset);
    if (Descriptor->Type != EfiLoaderCode ||
        !IsWinloadMemory (Descriptor->PhysicalStart,
          EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages))) {
      continue;
    }
    Status = SetWinloadProtection (Descriptor->PhysicalStart,
      EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages), FALSE);
    if (EFI_ERROR (Status)) {
      return Status;
    }
    Status = InstallTransferToKernelPatch (HummerAmuPatchStart,
      HummerAmuPatchEnd - HummerAmuPatchStart);
    if (EFI_ERROR (Status)) {
      SetWinloadProtection (Descriptor->PhysicalStart,
        EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages), TRUE);
      return Status;
    }
    Status = SetWinloadProtection (Descriptor->PhysicalStart,
      EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages), TRUE);
    if (EFI_ERROR (Status)) {
      return Status;
    }
    break;
  }
  UninstallWindowsKernelPatch ();
  return gBS->ExitBootServices (ImageHandle, MapKey);
}

EFI_STATUS
InstallWindowsKernelPatch (VOID)
{
  LocateMemoryAttributeProtocol ();
  mExitBootServices = gBS->ExitBootServices;
  gBS->ExitBootServices = ExitWindowsBootServices;
  gBS->Hdr.CRC32 = 0;
  return gBS->CalculateCrc32 (gBS, sizeof (*gBS), &gBS->Hdr.CRC32);
}

VOID
UninstallWindowsKernelPatch (VOID)
{
  gBS->ExitBootServices = mExitBootServices;
  gBS->Hdr.CRC32 = 0;
  gBS->CalculateCrc32 (gBS, sizeof (*gBS), &gBS->Hdr.CRC32);
}
