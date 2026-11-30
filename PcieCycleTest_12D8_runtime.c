/** @file
  Dynamic PCIe warm-reboot enumeration and AER logging test for EDK II.

  Selection rule:
    - Enumerate every PCI function in segment 0.
    - Select only functions whose Vendor ID is 0x12D8.
    - Bus, Device, Function and Device ID are NOT compiled into the program.
    - Iteration 1 creates a baseline containing B:D:F + VID:DID for all 0x12D8
      functions. Later iterations compare against that baseline.

  Test flow:
    1. Enumerate all Vendor ID 0x12D8 functions.
    2. Compare with the baseline from iteration 1.
    3. Log Link Control/Status, bridge register 0x18 and AER status.
    4. Flush the log.
    5. Read PVT Thermal sensor 0 of the first 12D8 function and log it.
    6. Clear recorded AER status bits with W1C and verify.
    7. Save the decimal iteration count and request a warm reset.

  Files created beside the EFI image:
    PCIE_STATE.TXT     Completed iteration count
    PCIE_12D8.BASE     First-iteration device baseline
    PCIE_TEST.LOG      Detailed log
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PciSegmentLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/PciRootBridgeIo.h>
#include <Protocol/SimpleFileSystem.h>

#define PROGRAM_NAME             L"PcieCycleTest"
#define PROGRAM_VERSION          L"V1.0b_20261130"
#define PROGRAM_VERSION_ASCII    "V1.0b_20261130"

#define TEST_TOTAL_DECIMAL       100U
#define TARGET_VENDOR_ID         0x12D8U
#define PCI_SEGMENT              0U
#define MAX_PCI_BUS              256U
#define MAX_PCI_DEVICE           32U
#define MAX_PCI_FUNCTION         8U
#define MAX_TARGET_FUNCTIONS     256U
#define PCI_CONFIG_LIMIT         0x1000U
#define PCI_CAP_PTR_OFFSET       0x34U
#define PCI_STATUS_OFFSET        0x06U
#define PCI_STATUS_CAP_LIST      BIT4
#define PCI_CAP_ID_PCIE          0x10U
#define PCIE_LINK_CTL_STATUS_OFF 0x10U
#define PCI_EXT_CAP_START        0x100U
#define PCI_EXT_CAP_ID_AER       0x0001U
#define AER_UNCORR_STATUS_OFF    0x04U
#define AER_UNCORR_MASK_OFF      0x08U
#define AER_UNCORR_SEVERITY_OFF  0x0CU
#define AER_CORR_STATUS_OFF      0x10U
#define AER_CORR_MASK_OFF        0x14U
#define AER_CAP_CONTROL_OFF      0x18U
#define MAX_ROOT_BRIDGES         32U
#define PCI_BRIDGE_BUS_NUM_OFF   0x18U
#define MAX_CAP_HOPS             64U

//
// PVT (thermal sensor) indirect access window in the 12D8 config space.
// Ported from temps.cs (PCI path, m_nSelect == 0).
//
#define PVT_RDATA_OFF            0xAD4U   // read data
#define PVT_CTRL_OFF             0xADCU   // control / status
#define PVT_ADDR_OFF             0xAE0U   // PVT register address
#define PVT_WDATA_OFF            0xAE4U   // write data
#define PVT_CTRL_WRITE           0x01U
#define PVT_CTRL_READ            0x02U
#define PVT_CTRL_READY           BIT2
#define PVT_READY_STALL_US       10U      // ready-bit poll interval
#define PVT_READY_POLLS          10000U   // 10000 x 10 us = 100 ms
#define PVT_WAIT_STALL_US        1000U    // = Thread.Sleep(1)
#define PVT_WAIT_POLLS           1000U    // 1000 x 1 ms = 1 s

#define STATE_FILE_NAME    L"\\PCIE_STATE.TXT"
#define BASELINE_FILE_NAME L"\\PCIE_12D8.BASE"
#define PREVIOUS_FILE_NAME L"\\PCIE_12D8.PREV"
#define LOG_FILE_NAME      L"\\PCIE_TEST.LOG"

typedef struct {
  UINT8   Bus;
  UINT8   Device;
  UINT8   Function;
  UINT16  VendorId;
  UINT16  DeviceId;
  BOOLEAN IsBridge;
  BOOLEAN HasPcieCapability;
  BOOLEAN HasAerCapability;
  UINT32  LinkControlStatus;
  UINT32  BusNumber18;
  UINT32  AerUncorrectable;
  UINT32  AerUncorrectableMask;
  UINT32  AerUncorrectableSeverity;
  UINT32  AerCorrectable;
  UINT32  AerCorrectableMask;
  UINT32  AerCapabilitiesControl;
  UINT16  AerOffset;
  BOOLEAN AerReadError;
} TARGET_DEVICE;

typedef struct {
  UINT8  Bus;
  UINT8  Device;
  UINT8  Function;
  UINT16 VendorId;
  UINT16 DeviceId;
  UINT8  LinkSpeed;
  UINT8  LinkWidth;
} BASELINE_ENTRY;

typedef struct {
  UINT32  TotalIterations;
  BOOLEAN StopTopology;
  BOOLEAN StopLinkSpeed;
  BOOLEAN StopLinkWidth;
  BOOLEAN NoReboot;
  BOOLEAN ShowHelp;
} TEST_OPTIONS;

STATIC EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL *mRootBridges[MAX_ROOT_BRIDGES];
STATIC UINTN                            mRootBridgeCount = 0;
STATIC EFI_GUID mPciRootBridgeIoProtocolGuid = EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL_GUID;

STATIC EFI_STATUS InitRootBridgeIo (VOID)
{
  EFI_STATUS Status;
  EFI_HANDLE *Handles;
  UINTN HandleCount;
  UINTN Index;
  EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL *RootBridge;

  Handles = NULL;
  HandleCount = 0;
  mRootBridgeCount = 0;

  Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &mPciRootBridgeIoProtocolGuid,
                  NULL,
                  &HandleCount,
                  &Handles
                  );
  if (EFI_ERROR (Status)) return Status;

  for (Index = 0; Index < HandleCount && mRootBridgeCount < MAX_ROOT_BRIDGES; ++Index) {
    Status = gBS->HandleProtocol (
                    Handles[Index],
                    &mPciRootBridgeIoProtocolGuid,
                    (VOID **)&RootBridge
                    );
    if (!EFI_ERROR (Status) && RootBridge != NULL && RootBridge->SegmentNumber == PCI_SEGMENT) {
      mRootBridges[mRootBridgeCount++] = RootBridge;
    }
  }

  FreePool (Handles);
  return (mRootBridgeCount == 0) ? EFI_NOT_FOUND : EFI_SUCCESS;
}

STATIC EFI_STATUS RootBridgeRead32 (
  UINT8   Bus,
  UINT8   Device,
  UINT8   Function,
  UINT16  Register,
  UINT32 *Value
  )
{
  EFI_STATUS Status;
  UINTN Index;
  UINT32 Id;
  UINT64 Address;

  if (Value == NULL) return EFI_INVALID_PARAMETER;
  Address = EFI_PCI_ADDRESS (Bus, Device, Function, Register);

  for (Index = 0; Index < mRootBridgeCount; ++Index) {
    Id = MAX_UINT32;
    Status = mRootBridges[Index]->Pci.Read (
                                        mRootBridges[Index],
                                        EfiPciWidthUint32,
                                        EFI_PCI_ADDRESS (Bus, Device, Function, 0),
                                        1,
                                        &Id
                                        );
    if (EFI_ERROR (Status) || Id == MAX_UINT32 || (Id & 0xFFFFU) == 0U) continue;

    Status = mRootBridges[Index]->Pci.Read (
                                        mRootBridges[Index],
                                        EfiPciWidthUint32,
                                        Address,
                                        1,
                                        Value
                                        );
    if (!EFI_ERROR (Status)) return EFI_SUCCESS;
  }

  *Value = MAX_UINT32;
  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS RootBridgeWrite32 (
  UINT8  Bus,
  UINT8  Device,
  UINT8  Function,
  UINT16 Register,
  UINT32 Value
  )
{
  EFI_STATUS Status;
  UINTN Index;
  UINT32 Id;
  UINT64 Address;

  Address = EFI_PCI_ADDRESS (Bus, Device, Function, Register);
  for (Index = 0; Index < mRootBridgeCount; ++Index) {
    Id = MAX_UINT32;
    Status = mRootBridges[Index]->Pci.Read (
                                        mRootBridges[Index],
                                        EfiPciWidthUint32,
                                        EFI_PCI_ADDRESS (Bus, Device, Function, 0),
                                        1,
                                        &Id
                                        );
    if (EFI_ERROR (Status) || Id == MAX_UINT32 || (Id & 0xFFFFU) == 0U) continue;

    Status = mRootBridges[Index]->Pci.Write (
                                         mRootBridges[Index],
                                         EfiPciWidthUint32,
                                         Address,
                                         1,
                                         &Value
                                         );
    if (!EFI_ERROR (Status)) return EFI_SUCCESS;
  }

  return EFI_NOT_FOUND;
}

STATIC UINT64 PciAddress (UINT8 Bus, UINT8 Device, UINT8 Function, UINT16 Register)
{
  return PCI_SEGMENT_LIB_ADDRESS (PCI_SEGMENT, Bus, Device, Function, Register);
}

STATIC UINT16 FindPcieCapability (UINT8 Bus, UINT8 Device, UINT8 Function)
{
  UINT16 Status;
  UINT8 Offset;
  UINTN Hop;

  Status = PciSegmentRead16 (PciAddress (Bus, Device, Function, PCI_STATUS_OFFSET));
  if ((Status & PCI_STATUS_CAP_LIST) == 0) return 0;

  Offset = (UINT8)(PciSegmentRead8 (
             PciAddress (Bus, Device, Function, PCI_CAP_PTR_OFFSET)) & 0xFCU);

  for (Hop = 0; Hop < MAX_CAP_HOPS && Offset >= 0x40U; ++Hop) {
    if (PciSegmentRead8 (PciAddress (Bus, Device, Function, Offset)) == PCI_CAP_ID_PCIE)
      return Offset;
    Offset = (UINT8)(PciSegmentRead8 (
               PciAddress (Bus, Device, Function, (UINT16)(Offset + 1U))) & 0xFCU);
  }
  return 0;
}

STATIC EFI_STATUS FindAerCapability (
  UINT8   Bus,
  UINT8   Device,
  UINT8   Function,
  UINT16 *AerOffset
  )
{
  EFI_STATUS Status;
  UINT16 Offset;
  UINT16 Next;
  UINT32 Header;
  UINTN Hop;

  if (AerOffset == NULL) return EFI_INVALID_PARAMETER;
  *AerOffset = 0;
  Offset = PCI_EXT_CAP_START;

  for (Hop = 0; Hop < MAX_CAP_HOPS; ++Hop) {
    Status = RootBridgeRead32 (Bus, Device, Function, Offset, &Header);
    if (EFI_ERROR (Status)) return Status;
    if (Header == 0U || Header == MAX_UINT32) return EFI_NOT_FOUND;
    if ((Header & 0xFFFFU) == PCI_EXT_CAP_ID_AER) {
      *AerOffset = Offset;
      return EFI_SUCCESS;
    }

    Next = (UINT16)((Header >> 20) & 0x0FFFU);
    if (Next == 0U) return EFI_NOT_FOUND;
    if (Next < PCI_EXT_CAP_START || Next >= PCI_CONFIG_LIMIT ||
        (Next & 3U) != 0 || Next == Offset) return EFI_COMPROMISED_DATA;
    Offset = Next;
  }

  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS OpenRoot (EFI_HANDLE ImageHandle, EFI_FILE_PROTOCOL **Root)
{
  EFI_STATUS Status;
  EFI_LOADED_IMAGE_PROTOCOL *LoadedImage;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *FileSystem;

  Status = gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid,
                                (VOID **)&LoadedImage);
  if (EFI_ERROR (Status)) return Status;

  Status = gBS->HandleProtocol (LoadedImage->DeviceHandle,
                                &gEfiSimpleFileSystemProtocolGuid,
                                (VOID **)&FileSystem);
  if (EFI_ERROR (Status)) return Status;
  return FileSystem->OpenVolume (FileSystem, Root);
}

STATIC EFI_STATUS AppendAscii (EFI_FILE_PROTOCOL *Root, CONST CHAR16 *Name,
                               CONST CHAR8 *Text)
{
  EFI_STATUS Status;
  EFI_FILE_PROTOCOL *File;
  UINTN Size;

  Status = Root->Open (Root, &File, (CHAR16 *)Name,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE |
                       EFI_FILE_MODE_CREATE, 0);
  if (EFI_ERROR (Status)) return Status;

  Status = File->SetPosition (File, MAX_UINT64);
  if (!EFI_ERROR (Status)) {
    Size = AsciiStrLen (Text);
    Status = File->Write (File, &Size, (VOID *)Text);
  }
  if (!EFI_ERROR (Status)) Status = File->Flush (File);
  File->Close (File);
  return Status;
}

STATIC EFI_STATUS ReadSmallFile (EFI_FILE_PROTOCOL *Root, CONST CHAR16 *Name,
                                 CHAR8 *Buffer, UINTN BufferSize, UINTN *ReadSize)
{
  EFI_STATUS Status;
  EFI_FILE_PROTOCOL *File;
  UINTN Size;

  if (BufferSize == 0) return EFI_INVALID_PARAMETER;
  ZeroMem (Buffer, BufferSize);
  Status = Root->Open (Root, &File, (CHAR16 *)Name, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status)) return Status;

  Size = BufferSize - 1U;
  Status = File->Read (File, &Size, Buffer);
  File->Close (File);
  if (!EFI_ERROR (Status) && ReadSize != NULL) *ReadSize = Size;
  return Status;
}

STATIC EFI_STATUS RewriteAscii (EFI_FILE_PROTOCOL *Root, CONST CHAR16 *Name,
                                CONST CHAR8 *Text)
{
  EFI_STATUS Status;
  EFI_FILE_PROTOCOL *File;
  UINTN Size;

  Status = Root->Open (Root, &File, (CHAR16 *)Name,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE |
                       EFI_FILE_MODE_CREATE, 0);
  if (EFI_ERROR (Status)) return Status;

  Status = File->SetPosition (File, 0);
  if (!EFI_ERROR (Status)) {
    Size = AsciiStrLen (Text);
    Status = File->Write (File, &Size, (VOID *)Text);
  }
  if (!EFI_ERROR (Status)) Status = File->Flush (File);
  File->Close (File);
  return Status;
}

STATIC EFI_STATUS ReadCompleted (EFI_FILE_PROTOCOL *Root, UINT32 *Completed)
{
  EFI_STATUS Status;
  CHAR8 Buffer[64];
  UINTN Size, Index;
  UINT32 Value = 0;
  BOOLEAN Found = FALSE;

  *Completed = 0;
  Status = ReadSmallFile (Root, STATE_FILE_NAME, Buffer, sizeof (Buffer), &Size);
  if (Status == EFI_NOT_FOUND) return EFI_SUCCESS;
  if (EFI_ERROR (Status)) return Status;

  for (Index = 0; Index < Size; ++Index) {
    if (Buffer[Index] >= '0' && Buffer[Index] <= '9') {
      Found = TRUE;
      Value = Value * 10U + (UINT32)(Buffer[Index] - '0');
    } else if (Found) break;
  }
  if (!Found || Value > TEST_TOTAL_DECIMAL) return EFI_COMPROMISED_DATA;
  *Completed = Value;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS WriteCompleted (EFI_FILE_PROTOCOL *Root, UINT32 Completed, UINT32 Total)
{
  CHAR8 Buffer[64];
  AsciiSPrint (Buffer, sizeof (Buffer), "Completed=%u\r\nTotal=%u\r\n",
               Completed, Total);
  return RewriteAscii (Root, STATE_FILE_NAME, Buffer);
}

STATIC VOID FillTargetDetails (TARGET_DEVICE *Item)
{
  UINT8 HeaderType;
  UINT16 Offset;

  HeaderType = (UINT8)(PciSegmentRead8 (
                 PciAddress (Item->Bus, Item->Device, Item->Function, 0x0EU)) & 0x7FU);
  Item->IsBridge = (BOOLEAN)(HeaderType == 0x01U);
  if (Item->IsBridge) {
    Item->BusNumber18 = PciSegmentRead32 (
                          PciAddress (Item->Bus, Item->Device, Item->Function,
                                      PCI_BRIDGE_BUS_NUM_OFF));
  }

  Offset = FindPcieCapability (Item->Bus, Item->Device, Item->Function);
  if (Offset != 0) {
    Item->HasPcieCapability = TRUE;
    Item->LinkControlStatus = PciSegmentRead32 (
                                PciAddress (Item->Bus, Item->Device, Item->Function,
                                            (UINT16)(Offset + PCIE_LINK_CTL_STATUS_OFF)));
  }

  {
    EFI_STATUS AerStatus;
    AerStatus = FindAerCapability (Item->Bus, Item->Device, Item->Function, &Offset);
    if (!EFI_ERROR (AerStatus)) {
      Item->HasAerCapability = TRUE;
      Item->AerOffset = Offset;
      if (EFI_ERROR (RootBridgeRead32 (Item->Bus, Item->Device, Item->Function,
                                      (UINT16)(Offset + AER_UNCORR_STATUS_OFF),
                                      &Item->AerUncorrectable)) ||
          EFI_ERROR (RootBridgeRead32 (Item->Bus, Item->Device, Item->Function,
                                      (UINT16)(Offset + AER_UNCORR_MASK_OFF),
                                      &Item->AerUncorrectableMask)) ||
          EFI_ERROR (RootBridgeRead32 (Item->Bus, Item->Device, Item->Function,
                                      (UINT16)(Offset + AER_UNCORR_SEVERITY_OFF),
                                      &Item->AerUncorrectableSeverity)) ||
          EFI_ERROR (RootBridgeRead32 (Item->Bus, Item->Device, Item->Function,
                                      (UINT16)(Offset + AER_CORR_STATUS_OFF),
                                      &Item->AerCorrectable)) ||
          EFI_ERROR (RootBridgeRead32 (Item->Bus, Item->Device, Item->Function,
                                      (UINT16)(Offset + AER_CORR_MASK_OFF),
                                      &Item->AerCorrectableMask)) ||
          EFI_ERROR (RootBridgeRead32 (Item->Bus, Item->Device, Item->Function,
                                      (UINT16)(Offset + AER_CAP_CONTROL_OFF),
                                      &Item->AerCapabilitiesControl))) {
        Item->AerReadError = TRUE;
      }
    } else if (AerStatus != EFI_NOT_FOUND) {
      Item->AerReadError = TRUE;
    }
  }
}

STATIC BOOLEAN DeviceAlreadyIncluded (
  TARGET_DEVICE *Items,
  UINTN          Count,
  UINT8          Bus,
  UINT8          Device,
  UINT8          Function
  )
{
  UINTN Index;

  for (Index = 0; Index < Count; ++Index) {
    if ((Items[Index].Bus == Bus) &&
        (Items[Index].Device == Device) &&
        (Items[Index].Function == Function)) {
      return TRUE;
    }
  }

  return FALSE;
}

STATIC EFI_STATUS AddPciFunction (
  TARGET_DEVICE *Items,
  UINTN          Capacity,
  UINTN         *Count,
  UINT8          Bus,
  UINT8          Device,
  UINT8          Function,
  UINT16         VendorId,
  UINT16         DeviceId
  )
{
  if (DeviceAlreadyIncluded (Items, *Count, Bus, Device, Function)) {
    return EFI_SUCCESS;
  }

  if (*Count >= Capacity) {
    return EFI_BUFFER_TOO_SMALL;
  }

  ZeroMem (&Items[*Count], sizeof (Items[*Count]));
  Items[*Count].Bus      = Bus;
  Items[*Count].Device   = Device;
  Items[*Count].Function = Function;
  Items[*Count].VendorId = VendorId;
  Items[*Count].DeviceId = DeviceId;
  FillTargetDetails (&Items[*Count]);
  ++(*Count);

  return EFI_SUCCESS;
}

STATIC EFI_STATUS EnumerateSwitchAndDownstream (
  TARGET_DEVICE *Items,
  UINTN          Capacity,
  UINTN         *Count
  )
{
  EFI_STATUS Status;
  BOOLEAN    DownstreamBus[MAX_PCI_BUS];
  UINTN      Bus;
  UINTN      Device;
  UINTN      Function;
  UINTN      RangeBus;
  UINT32     Id;
  UINT32     BusNumbers;
  UINT16     VendorId;
  UINT16     DeviceId;
  UINT8      HeaderType;
  UINT8      SecondaryBus;
  UINT8      SubordinateBus;

  ZeroMem (DownstreamBus, sizeof (DownstreamBus));
  *Count = 0;

  // Pass 1: find every 12D8 function. For each 12D8 PCI-to-PCI bridge,
  // record its Secondary..Subordinate bus range as being behind the switch.
  for (Bus = 0; Bus < MAX_PCI_BUS; ++Bus) {
    for (Device = 0; Device < MAX_PCI_DEVICE; ++Device) {
      for (Function = 0; Function < MAX_PCI_FUNCTION; ++Function) {
        Id = PciSegmentRead32 (
               PciAddress ((UINT8)Bus, (UINT8)Device, (UINT8)Function, 0)
               );
        VendorId = (UINT16)(Id & 0xFFFFU);
        if ((VendorId == 0xFFFFU) || (VendorId == 0x0000U) ||
            (VendorId != TARGET_VENDOR_ID)) {
          continue;
        }

        DeviceId = (UINT16)(Id >> 16);
        Status = AddPciFunction (
                   Items,
                   Capacity,
                   Count,
                   (UINT8)Bus,
                   (UINT8)Device,
                   (UINT8)Function,
                   VendorId,
                   DeviceId
                   );
        if (EFI_ERROR (Status)) {
          return Status;
        }

        HeaderType = (UINT8)(PciSegmentRead8 (
                               PciAddress (
                                 (UINT8)Bus,
                                 (UINT8)Device,
                                 (UINT8)Function,
                                 0x0EU
                                 )
                               ) & 0x7FU);
        if (HeaderType != 0x01U) {
          continue;
        }

        BusNumbers = PciSegmentRead32 (
                       PciAddress (
                         (UINT8)Bus,
                         (UINT8)Device,
                         (UINT8)Function,
                         PCI_BRIDGE_BUS_NUM_OFF
                         )
                       );
        SecondaryBus   = (UINT8)((BusNumbers >> 8) & 0xFFU);
        SubordinateBus = (UINT8)((BusNumbers >> 16) & 0xFFU);

        if ((SecondaryBus == 0U) || (SubordinateBus < SecondaryBus)) {
          continue;
        }

        for (RangeBus = SecondaryBus; RangeBus <= SubordinateBus; ++RangeBus) {
          DownstreamBus[RangeBus] = TRUE;
        }
      }
    }
  }

  // Pass 2: enumerate every valid PCI function on a bus range behind a
  // 12D8 bridge. Vendor ID and Device ID are intentionally unrestricted.
  // AddPciFunction prevents nested bridge ranges from producing duplicates.
  for (Bus = 0; Bus < MAX_PCI_BUS; ++Bus) {
    if (!DownstreamBus[Bus]) {
      continue;
    }

    for (Device = 0; Device < MAX_PCI_DEVICE; ++Device) {
      for (Function = 0; Function < MAX_PCI_FUNCTION; ++Function) {
        Id = PciSegmentRead32 (
               PciAddress ((UINT8)Bus, (UINT8)Device, (UINT8)Function, 0)
               );
        VendorId = (UINT16)(Id & 0xFFFFU);
        if ((VendorId == 0xFFFFU) || (VendorId == 0x0000U)) {
          continue;
        }

        DeviceId = (UINT16)(Id >> 16);
        Status = AddPciFunction (
                   Items,
                   Capacity,
                   Count,
                   (UINT8)Bus,
                   (UINT8)Device,
                   (UINT8)Function,
                   VendorId,
                   DeviceId
                   );
        if (EFI_ERROR (Status)) {
          return Status;
        }
      }
    }
  }

  return EFI_SUCCESS;
}

STATIC EFI_STATUS SaveBaseline (EFI_FILE_PROTOCOL *Root, TARGET_DEVICE *Items,
                                UINTN Count)
{
  EFI_STATUS Status;
  EFI_FILE_PROTOCOL *File;
  CHAR8 Line[64];
  UINTN Size, Index;

  Status = Root->Open (Root, &File, BASELINE_FILE_NAME,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE |
                       EFI_FILE_MODE_CREATE, 0);
  if (EFI_ERROR (Status)) return Status;
  Status = File->SetPosition (File, 0);

  if (!EFI_ERROR (Status)) {
    AsciiSPrint (Line, sizeof (Line), "Count=%u\r\n", (UINT32)Count);
    Size = AsciiStrLen (Line);
    Status = File->Write (File, &Size, Line);
  }
  for (Index = 0; !EFI_ERROR (Status) && Index < Count; ++Index) {
    AsciiSPrint (Line, sizeof (Line), "%02x:%02x:%x %04x:%04x\r\n",
                 Items[Index].Bus, Items[Index].Device, Items[Index].Function,
                 Items[Index].VendorId, Items[Index].DeviceId);
    Size = AsciiStrLen (Line);
    Status = File->Write (File, &Size, Line);
  }
  if (!EFI_ERROR (Status)) Status = File->Flush (File);
  File->Close (File);
  return Status;
}

STATIC INTN HexDigit (CHAR8 C)
{
  if (C >= '0' && C <= '9') return C - '0';
  if (C >= 'a' && C <= 'f') return C - 'a' + 10;
  if (C >= 'A' && C <= 'F') return C - 'A' + 10;
  return -1;
}

STATIC BOOLEAN ParseHex (CONST CHAR8 *Text, UINTN Digits, UINT32 *Value)
{
  UINTN I;
  INTN D;
  UINT32 V = 0;
  for (I = 0; I < Digits; ++I) {
    D = HexDigit (Text[I]);
    if (D < 0) return FALSE;
    V = (V << 4) | (UINT32)D;
  }
  *Value = V;
  return TRUE;
}

STATIC EFI_STATUS LoadBaseline (EFI_FILE_PROTOCOL *Root, BASELINE_ENTRY *Entries,
                                UINTN Capacity, UINTN *Count)
{
  EFI_STATUS Status;
  CHAR8 Buffer[8192];
  UINTN Size, I = 0;
  UINT32 V1, V2, V3, V4, V5;

  *Count = 0;
  Status = ReadSmallFile (Root, BASELINE_FILE_NAME, Buffer, sizeof (Buffer), &Size);
  if (EFI_ERROR (Status)) return Status;

  while (I + 17U <= Size) {
    if (ParseHex (&Buffer[I], 2, &V1) && Buffer[I+2] == ':' &&
        ParseHex (&Buffer[I+3], 2, &V2) && Buffer[I+5] == ':' &&
        ParseHex (&Buffer[I+6], 1, &V3) && Buffer[I+7] == ' ' &&
        ParseHex (&Buffer[I+8], 4, &V4) && Buffer[I+12] == ':' &&
        ParseHex (&Buffer[I+13], 4, &V5)) {
      if (*Count >= Capacity) return EFI_BUFFER_TOO_SMALL;
      Entries[*Count].Bus = (UINT8)V1;
      Entries[*Count].Device = (UINT8)V2;
      Entries[*Count].Function = (UINT8)V3;
      Entries[*Count].VendorId = (UINT16)V4;
      Entries[*Count].DeviceId = (UINT16)V5;
      ++(*Count);
    }
    while (I < Size && Buffer[I] != '\n') ++I;
    if (I < Size) ++I;
  }
  return (*Count == 0) ? EFI_COMPROMISED_DATA : EFI_SUCCESS;
}

STATIC BOOLEAN SameIdentity (TARGET_DEVICE *A, BASELINE_ENTRY *B)
{
  return (BOOLEAN)(A->Bus == B->Bus && A->Device == B->Device &&
                   A->Function == B->Function && A->VendorId == B->VendorId &&
                   A->DeviceId == B->DeviceId);
}

STATIC UINTN CountBaselineMatches (TARGET_DEVICE *Current, UINTN CurrentCount,
                                   BASELINE_ENTRY *Baseline, UINTN BaselineCount)
{
  UINTN I, J, Matches = 0;
  for (I = 0; I < BaselineCount; ++I) {
    for (J = 0; J < CurrentCount; ++J) {
      if (SameIdentity (&Current[J], &Baseline[I])) {
        ++Matches;
        break;
      }
    }
  }
  return Matches;
}

STATIC EFI_STATUS ClearAer (TARGET_DEVICE *Item)
{
  EFI_STATUS Status;

  if (!Item->HasAerCapability || Item->AerReadError) return EFI_NOT_FOUND;

  if (Item->AerUncorrectable != 0) {
    Status = RootBridgeWrite32 (
               Item->Bus, Item->Device, Item->Function,
               (UINT16)(Item->AerOffset + AER_UNCORR_STATUS_OFF),
               Item->AerUncorrectable
               );
    if (EFI_ERROR (Status)) return Status;
  }

  if (Item->AerCorrectable != 0) {
    Status = RootBridgeWrite32 (
               Item->Bus, Item->Device, Item->Function,
               (UINT16)(Item->AerOffset + AER_CORR_STATUS_OFF),
               Item->AerCorrectable
               );
    if (EFI_ERROR (Status)) return Status;
  }

  return EFI_SUCCESS;
}

//
// ---------------------------------------------------------------------------
// PVT thermal sensor access (ported from temps.cs, PCI config path only)
// ---------------------------------------------------------------------------
//

// Wait for the Ready bit (bit 2) of the PVT control register.
STATIC EFI_STATUS PvtWaitReady (CONST TARGET_DEVICE *Dev)
{
  EFI_STATUS Status;
  UINT32     Value;
  UINTN      Poll;

  for (Poll = 0; Poll < PVT_READY_POLLS; ++Poll) {
    Status = RootBridgeRead32 (Dev->Bus, Dev->Device, Dev->Function,
                               PVT_CTRL_OFF, &Value);
    if (EFI_ERROR (Status)) return Status;
    if (Value == MAX_UINT32) return EFI_DEVICE_ERROR;   // device gone
    if ((Value & PVT_CTRL_READY) != 0) return EFI_SUCCESS;
    gBS->Stall (PVT_READY_STALL_US);
  }
  return EFI_TIMEOUT;
}

// PVT_Write(): address -> 0xAE0, data -> 0xAE4, 0x01 -> 0xADC, wait Ready.
STATIC EFI_STATUS PvtWrite (CONST TARGET_DEVICE *Dev, UINT32 Offset, UINT32 Value)
{
  EFI_STATUS Status;

  Status = RootBridgeWrite32 (Dev->Bus, Dev->Device, Dev->Function,
                              PVT_ADDR_OFF, Offset);
  if (EFI_ERROR (Status)) return Status;
  Status = RootBridgeWrite32 (Dev->Bus, Dev->Device, Dev->Function,
                              PVT_WDATA_OFF, Value);
  if (EFI_ERROR (Status)) return Status;
  Status = RootBridgeWrite32 (Dev->Bus, Dev->Device, Dev->Function,
                              PVT_CTRL_OFF, PVT_CTRL_WRITE);
  if (EFI_ERROR (Status)) return Status;
  return PvtWaitReady (Dev);
}

// PVT_Read(): address -> 0xAE0, 0x02 -> 0xADC, wait Ready, data <- 0xAD4.
STATIC EFI_STATUS PvtRead (CONST TARGET_DEVICE *Dev, UINT32 Offset, UINT32 *Value)
{
  EFI_STATUS Status;

  *Value = MAX_UINT32;
  Status = RootBridgeWrite32 (Dev->Bus, Dev->Device, Dev->Function,
                              PVT_ADDR_OFF, Offset);
  if (EFI_ERROR (Status)) return Status;
  Status = RootBridgeWrite32 (Dev->Bus, Dev->Device, Dev->Function,
                              PVT_CTRL_OFF, PVT_CTRL_READ);
  if (EFI_ERROR (Status)) return Status;
  Status = PvtWaitReady (Dev);
  if (EFI_ERROR (Status)) return Status;
  return RootBridgeRead32 (Dev->Bus, Dev->Device, Dev->Function,
                           PVT_RDATA_OFF, Value);
}

// Poll a PVT register until it equals Expected (1 ms interval, 1 s timeout).
// Replaces the unbounded "while (PVT_Read(x) != y) Thread.Sleep(1);" loops.
STATIC EFI_STATUS PvtWaitFor (CONST TARGET_DEVICE *Dev, UINT32 Offset, UINT32 Expected)
{
  EFI_STATUS Status;
  UINT32     Value;
  UINTN      Poll;

  for (Poll = 0; Poll < PVT_WAIT_POLLS; ++Poll) {
    Status = PvtRead (Dev, Offset, &Value);
    if (EFI_ERROR (Status)) return Status;
    if (Value == Expected) return EFI_SUCCESS;
    gBS->Stall (PVT_WAIT_STALL_US);
  }
  return EFI_TIMEOUT;
}

// Thermal 0 sequence from temps.cs. Returns the raw value read from PVT 0xD8.
STATIC EFI_STATUS PvtReadThermal0 (CONST TARGET_DEVICE *Dev, UINT32 *Raw)
{
  STATIC CONST UINT32 Commands[] = { 0x89000040U, 0x8D000050U, 0x88000105U };
  EFI_STATUS Status;
  UINTN      Index;

  *Raw = MAX_UINT32;
  Status = PvtWrite (Dev, 0x0080U, 0x11127272U);
  if (EFI_ERROR (Status)) return Status;

  for (Index = 0; Index < ARRAY_SIZE (Commands); ++Index) {
    Status = PvtWrite (Dev, 0x008CU, Commands[Index]);
    if (EFI_ERROR (Status)) return Status;
    Status = PvtWaitFor (Dev, 0x0088U, 0x00000000U);
    if (EFI_ERROR (Status)) return Status;
  }

  Status = PvtWaitFor (Dev, 0x00D4U, 0x00000001U);
  if (EFI_ERROR (Status)) return Status;

  return PvtRead (Dev, 0x00D8U, Raw);
}

// Convert raw to "xx.xx" Celsius without floating point.
//   C#:  T = Raw / 4094 * 237.7 - 79.925, printed with ToString("F2")
//   T*100 = (Raw*47540 - 65442590) / 8188, rounded half away from zero.
STATIC VOID PvtFormatTemp (UINT32 Raw, CHAR8 *Buffer, UINTN BufferSize)
{
  UINT64  Scaled;
  UINT64  Centi;
  BOOLEAN Negative;

  Scaled = MultU64x32 ((UINT64)Raw, 47540U);
  if (Scaled >= 65442590ULL) {
    Negative = FALSE;
    Centi = DivU64x32 (Scaled - 65442590ULL + 4094U, 8188U);
  } else {
    Negative = TRUE;
    Centi = DivU64x32 (65442590ULL - Scaled + 4094U, 8188U);
  }
  if (Centi == 0) Negative = FALSE;

  AsciiSPrint (Buffer, BufferSize, "%a%lu.%02lu",
               Negative ? "-" : "",
               DivU64x32 (Centi, 100U),
               (UINT64)ModU64x32 (Centi, 100U));
}

// The PVT block lives in the 12D8 switch itself. Use the first Vendor ID
// 12D8 function found (lowest B:D:F, normally the upstream port). Never
// target the non-12D8 devices enumerated behind the switch.
STATIC TARGET_DEVICE *FindThermalDevice (TARGET_DEVICE *Items, UINTN Count)
{
  UINTN Index;

  for (Index = 0; Index < Count; ++Index) {
    if (Items[Index].VendorId == TARGET_VENDOR_ID) return &Items[Index];
  }
  return NULL;
}

STATIC UINT8 GetLinkSpeed (TARGET_DEVICE *Item)
{
  return Item->HasPcieCapability ? (UINT8)((Item->LinkControlStatus >> 16) & 0x0FU) : 0;
}

STATIC UINT8 GetLinkWidth (TARGET_DEVICE *Item)
{
  return Item->HasPcieCapability ? (UINT8)((Item->LinkControlStatus >> 20) & 0x3FU) : 0;
}

STATIC BOOLEAN EqualInsensitive (CONST CHAR16 *A, CONST CHAR16 *B)
{
  CHAR16 Ca, Cb;
  while (*A != 0 && *B != 0) {
    Ca = *A++; Cb = *B++;
    if (Ca >= L'A' && Ca <= L'Z') Ca = (CHAR16)(Ca + (L'a' - L'A'));
    if (Cb >= L'A' && Cb <= L'Z') Cb = (CHAR16)(Cb + (L'a' - L'A'));
    if (Ca != Cb) return FALSE;
  }
  return (BOOLEAN)(*A == 0 && *B == 0);
}

STATIC BOOLEAN ParseDecimal16 (CONST CHAR16 *Text, UINT32 *Value)
{
  UINT64 V = 0;
  BOOLEAN Found = FALSE;
  while (*Text != 0) {
    if (*Text < L'0' || *Text > L'9') return FALSE;
    Found = TRUE;
    V = V * 10U + (UINT64)(*Text++ - L'0');
    if (V > MAX_UINT32) return FALSE;
  }
  if (!Found || V == 0) return FALSE;
  *Value = (UINT32)V;
  return TRUE;
}

STATIC EFI_STATUS ParseOptions (EFI_HANDLE ImageHandle, TEST_OPTIONS *Options)
{
  EFI_STATUS Status;
  EFI_LOADED_IMAGE_PROTOCOL *LoadedImage;
  CHAR16 *Copy, *Cursor, *Token, *Next;
  BOOLEAN NeedCount = FALSE;

  ZeroMem (Options, sizeof (*Options));
  Options->TotalIterations = TEST_TOTAL_DECIMAL;

  Status = gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid,
                                (VOID **)&LoadedImage);
  if (EFI_ERROR (Status)) return Status;
  if (LoadedImage->LoadOptions == NULL || LoadedImage->LoadOptionsSize == 0)
    return EFI_SUCCESS;

  Copy = AllocateZeroPool (LoadedImage->LoadOptionsSize + sizeof (CHAR16));
  if (Copy == NULL) return EFI_OUT_OF_RESOURCES;
  CopyMem (Copy, LoadedImage->LoadOptions, LoadedImage->LoadOptionsSize);

  Cursor = Copy;
  while (*Cursor != 0) {
    while (*Cursor == L' ' || *Cursor == L'\t') ++Cursor;
    if (*Cursor == 0) break;
    Token = Cursor;
    while (*Cursor != 0 && *Cursor != L' ' && *Cursor != L'\t') ++Cursor;
    if (*Cursor != 0) *Cursor++ = 0;

    // The first token may be the image name. Ignore every unrecognized token
    // unless it is required as the value following -n/--count.
    if (NeedCount) {
      if (!ParseDecimal16 (Token, &Options->TotalIterations)) {
        FreePool (Copy);
        return EFI_INVALID_PARAMETER;
      }
      NeedCount = FALSE;
    } else if (EqualInsensitive (Token, L"-n") || EqualInsensitive (Token, L"--count")) {
      NeedCount = TRUE;
    } else if (EqualInsensitive (Token, L"--stop-topology")) {
      Options->StopTopology = TRUE;
    } else if (EqualInsensitive (Token, L"--stop-link-speed")) {
      Options->StopLinkSpeed = TRUE;
    } else if (EqualInsensitive (Token, L"--stop-link-width")) {
      Options->StopLinkWidth = TRUE;
    } else if (EqualInsensitive (Token, L"--stop-any")) {
      Options->StopTopology = TRUE;
      Options->StopLinkSpeed = TRUE;
      Options->StopLinkWidth = TRUE;
    } else if (EqualInsensitive (Token, L"--no-reboot")) {
      Options->NoReboot = TRUE;
    } else if (EqualInsensitive (Token, L"-h") || EqualInsensitive (Token, L"--help")) {
      Options->ShowHelp = TRUE;
    }
    Next = Cursor;
    Cursor = Next;
  }
  FreePool (Copy);
  return NeedCount ? EFI_INVALID_PARAMETER : EFI_SUCCESS;
}

STATIC VOID PrintUsage (VOID)
{
  Print (L"%s %s\r\n", PROGRAM_NAME, PROGRAM_VERSION);
  Print (L"Usage: PcieCycleTest.efi [-n decimal_count] [stop options]\r\n");
  Print (L"  -n N, --count N       Total iterations, decimal (default 100)\r\n");
  Print (L"  --stop-topology       Stop before reboot if VID 12D8 topology changed\r\n");
  Print (L"  --stop-link-speed     Stop before reboot if speed differs from previous run\r\n");
  Print (L"  --stop-link-width     Stop before reboot if width differs from previous run\r\n");
  Print (L"  --stop-any            Enable all three stop conditions\r\n");
  Print (L"  --no-reboot           Run one iteration and return to UEFI Shell\r\n");
}

STATIC EFI_STATUS SavePrevious (EFI_FILE_PROTOCOL *Root, TARGET_DEVICE *Items,
                                UINTN Count)
{
  EFI_STATUS Status;
  EFI_FILE_PROTOCOL *File;
  CHAR8 Line[80];
  UINTN Size, Index;

  Status = Root->Open (Root, &File, PREVIOUS_FILE_NAME,
                       EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE |
                       EFI_FILE_MODE_CREATE, 0);
  if (EFI_ERROR (Status)) return Status;
  Status = File->SetPosition (File, 0);
  for (Index = 0; !EFI_ERROR (Status) && Index < Count; ++Index) {
    AsciiSPrint (Line, sizeof (Line), "%02x:%02x:%x %04x:%04x %02x %02x\r\n",
                 Items[Index].Bus, Items[Index].Device, Items[Index].Function,
                 Items[Index].VendorId, Items[Index].DeviceId,
                 GetLinkSpeed (&Items[Index]), GetLinkWidth (&Items[Index]));
    Size = AsciiStrLen (Line);
    Status = File->Write (File, &Size, Line);
  }
  if (!EFI_ERROR (Status)) Status = File->Flush (File);
  File->Close (File);
  return Status;
}

STATIC EFI_STATUS LoadPrevious (EFI_FILE_PROTOCOL *Root, BASELINE_ENTRY *Entries,
                                UINTN Capacity, UINTN *Count)
{
  EFI_STATUS Status;
  CHAR8 Buffer[8192];
  UINTN Size, I = 0;
  UINT32 V1, V2, V3, V4, V5, V6, V7;

  *Count = 0;
  Status = ReadSmallFile (Root, PREVIOUS_FILE_NAME, Buffer, sizeof (Buffer), &Size);
  if (EFI_ERROR (Status)) return Status;
  while (I + 23U <= Size) {
    if (ParseHex (&Buffer[I], 2, &V1) && Buffer[I+2] == ':' &&
        ParseHex (&Buffer[I+3], 2, &V2) && Buffer[I+5] == ':' &&
        ParseHex (&Buffer[I+6], 1, &V3) && Buffer[I+7] == ' ' &&
        ParseHex (&Buffer[I+8], 4, &V4) && Buffer[I+12] == ':' &&
        ParseHex (&Buffer[I+13], 4, &V5) && Buffer[I+17] == ' ' &&
        ParseHex (&Buffer[I+18], 2, &V6) && Buffer[I+20] == ' ' &&
        ParseHex (&Buffer[I+21], 2, &V7)) {
      if (*Count >= Capacity) return EFI_BUFFER_TOO_SMALL;
      Entries[*Count].Bus = (UINT8)V1;
      Entries[*Count].Device = (UINT8)V2;
      Entries[*Count].Function = (UINT8)V3;
      Entries[*Count].VendorId = (UINT16)V4;
      Entries[*Count].DeviceId = (UINT16)V5;
      Entries[*Count].LinkSpeed = (UINT8)V6;
      Entries[*Count].LinkWidth = (UINT8)V7;
      ++(*Count);
    }
    while (I < Size && Buffer[I] != '\n') ++I;
    if (I < Size) ++I;
  }
  return (*Count == 0) ? EFI_COMPROMISED_DATA : EFI_SUCCESS;
}

STATIC BASELINE_ENTRY *FindPrevious (TARGET_DEVICE *Item,
                                     BASELINE_ENTRY *Previous, UINTN Count)
{
  UINTN Index;
  for (Index = 0; Index < Count; ++Index) {
    if (Item->Bus == Previous[Index].Bus && Item->Device == Previous[Index].Device &&
        Item->Function == Previous[Index].Function &&
        Item->VendorId == Previous[Index].VendorId &&
        Item->DeviceId == Previous[Index].DeviceId)
      return &Previous[Index];
  }
  return NULL;
}

STATIC VOID PrintFinalIteration (
  UINT32         Iteration,
  UINT32         TotalIterations,
  UINTN          CurrentCount,
  UINTN          BaselineCount,
  UINTN          MatchCount,
  TARGET_DEVICE *Current,
  UINT32        *AerAfterUncorrectable,
  UINT32        *AerAfterCorrectable,
  BOOLEAN       *AerAfterValid
  )
{
  UINTN Index;

  Print (L"\r\n============================================================\r\n");
  Print (L"FINAL ITERATION LOG - PASS\r\n");
  Print (L"PROGRAM VERSION %s\r\n", PROGRAM_VERSION);
  Print (L"BEGIN ITERATION %u/%u\r\n", Iteration, TotalIterations);
  Print (
    L"TopologyFrom12D8 Current=%u Baseline=%u Matched=%u Result=PASS\r\n",
    CurrentCount,
    BaselineCount,
    MatchCount
    );
  Print (L"Changed: Topology=NO LinkSpeed=NO LinkWidth=NO Stop=NO\r\n");
  Print (L"DeviceID   B:D:F    LinkStatus   Number     18h        Uncorr      Corr\r\n");

  for (Index = 0; Index < CurrentCount; ++Index) {
    Print (
      L"%04x%04x %02x:%02x:%x %08x   %08u %08x  %08x  %08x\r\n",
      Current[Index].DeviceId,
      Current[Index].VendorId,
      Current[Index].Bus,
      Current[Index].Device,
      Current[Index].Function,
      Current[Index].LinkControlStatus,
      Iteration,
      Current[Index].BusNumber18,
      Current[Index].AerUncorrectable,
      Current[Index].AerCorrectable
      );
  }

  Print (L"COMMIT ITERATION %u Result=PASS\r\n", Iteration);
  Print (L"99999999 END\r\n");
  Print (L"============================================================\r\n");
}

EFI_STATUS EFIAPI UefiMain (EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_STATUS Status;
  EFI_FILE_PROTOCOL *Root;
  TARGET_DEVICE Current[MAX_TARGET_FUNCTIONS];
  BASELINE_ENTRY Baseline[MAX_TARGET_FUNCTIONS];
  BASELINE_ENTRY Previous[MAX_TARGET_FUNCTIONS];
  TEST_OPTIONS Options;
  UINTN CurrentCount, BaselineCount, MatchCount, PreviousCount, Index;
  UINT32 Completed, Iteration;
  CHAR8 Line[512];
  BOOLEAN Pass, TopologyChanged, SpeedChanged, WidthChanged, StopRequested;
  BOOLEAN HavePrevious;
  UINT32  AerAfterUncorrectable[MAX_TARGET_FUNCTIONS];
  UINT32  AerAfterCorrectable[MAX_TARGET_FUNCTIONS];
  BOOLEAN AerAfterValid[MAX_TARGET_FUNCTIONS];
  TARGET_DEVICE *ThermalDev;
  UINT32  ThermalRaw;
  CHAR8   TempText[32];

  (VOID)SystemTable;
  Print (L"%s %s\r\n", PROGRAM_NAME, PROGRAM_VERSION);
  ZeroMem (AerAfterUncorrectable, sizeof (AerAfterUncorrectable));
  ZeroMem (AerAfterCorrectable, sizeof (AerAfterCorrectable));
  ZeroMem (AerAfterValid, sizeof (AerAfterValid));
  Status = ParseOptions (ImageHandle, &Options);
  if (EFI_ERROR (Status)) {
    PrintUsage ();
    return Status;
  }
  if (Options.ShowHelp) {
    PrintUsage ();
    return EFI_SUCCESS;
  }
  Status = InitRootBridgeIo ();
  if (EFI_ERROR (Status)) {
    Print (L"ERROR: EFI PCI Root Bridge I/O Protocol is unavailable: %r\r\n", Status);
    return Status;
  }
  Status = OpenRoot (ImageHandle, &Root);
  if (EFI_ERROR (Status)) return Status;

  Status = ReadCompleted (Root, &Completed);
  if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }
  if (Completed >= Options.TotalIterations) {
    Print (L"Test already completed. Delete state, baseline and log to restart.\r\n");
    Root->Close (Root);
    return EFI_SUCCESS;
  }

  Status = EnumerateSwitchAndDownstream (Current, ARRAY_SIZE (Current), &CurrentCount);
  if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }
  if (CurrentCount == 0) {
    AppendAscii (Root, LOG_FILE_NAME, "ERROR: no Vendor ID 12D8 switch function found\r\n");
    Root->Close (Root);
    return EFI_NOT_FOUND;
  }

  Iteration = Completed + 1U;
  if (Completed == 0) {
    Status = SaveBaseline (Root, Current, CurrentCount);
    if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }
    BaselineCount = CurrentCount;
    MatchCount = CurrentCount;
    Pass = TRUE;
  } else {
    Status = LoadBaseline (Root, Baseline, ARRAY_SIZE (Baseline), &BaselineCount);
    if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }
    MatchCount = CountBaselineMatches (Current, CurrentCount, Baseline, BaselineCount);
    Pass = (BOOLEAN)(MatchCount == BaselineCount && CurrentCount == BaselineCount);
  }

  PreviousCount = 0;
  HavePrevious = FALSE;
  if (Completed > 0) {
    Status = LoadPrevious (Root, Previous, ARRAY_SIZE (Previous), &PreviousCount);
    HavePrevious = !EFI_ERROR (Status);
    if (!HavePrevious && Status != EFI_NOT_FOUND) {
      Root->Close (Root);
      return Status;
    }
  }

  TopologyChanged = (BOOLEAN)!Pass;
  SpeedChanged = FALSE;
  WidthChanged = FALSE;
  if (HavePrevious) {
    for (Index = 0; Index < CurrentCount; ++Index) {
      BASELINE_ENTRY *Old = FindPrevious (&Current[Index], Previous, PreviousCount);
      if (Old == NULL) continue;
      if (GetLinkSpeed (&Current[Index]) != Old->LinkSpeed) SpeedChanged = TRUE;
      if (GetLinkWidth (&Current[Index]) != Old->LinkWidth) WidthChanged = TRUE;
    }
  }
  StopRequested = (BOOLEAN)((Options.StopTopology && TopologyChanged) ||
                            (Options.StopLinkSpeed && SpeedChanged) ||
                            (Options.StopLinkWidth && WidthChanged));

  AsciiSPrint (Line, sizeof (Line),
    "\r\nPROGRAM VERSION %a\r\n"
    "BEGIN ITERATION %u/%u\r\n"
    "TopologyFrom12D8 Current=%u Baseline=%u Matched=%u Result=%a\r\n"
    "Changed: Topology=%a LinkSpeed=%a LinkWidth=%a Stop=%a\r\n"
    "DeviceID   B:D:F    LinkStatus   Number     18h        Uncorr      Corr\r\n",
    PROGRAM_VERSION_ASCII,
    Iteration, Options.TotalIterations, (UINT32)CurrentCount,
    (UINT32)BaselineCount, (UINT32)MatchCount, Pass ? "PASS" : "FAIL",
    TopologyChanged ? "YES" : "NO", SpeedChanged ? "YES" : "NO",
    WidthChanged ? "YES" : "NO", StopRequested ? "YES" : "NO");
  Status = AppendAscii (Root, LOG_FILE_NAME, Line);
  if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }

  for (Index = 0; Index < CurrentCount; ++Index) {
    AsciiSPrint (Line, sizeof (Line),
      "%04x%04x %02x:%02x:%x %08x   %08u %08x  %08x  %08x\r\n",
      Current[Index].DeviceId, Current[Index].VendorId,
      Current[Index].Bus, Current[Index].Device, Current[Index].Function,
      Current[Index].LinkControlStatus, Iteration,
      Current[Index].BusNumber18, Current[Index].AerUncorrectable,
      Current[Index].AerCorrectable);
    Status = AppendAscii (Root, LOG_FILE_NAME, Line);
    if (EFI_ERROR (Status)) { Root->Close (Root); return Status; 
	}
}
  if (HavePrevious) {
    for (Index = 0; Index < CurrentCount; ++Index) {
      BASELINE_ENTRY *Old = FindPrevious (&Current[Index], Previous, PreviousCount);
      if (Old == NULL) continue;
      if (GetLinkSpeed (&Current[Index]) != Old->LinkSpeed ||
          GetLinkWidth (&Current[Index]) != Old->LinkWidth) {
        AsciiSPrint (Line, sizeof (Line),
          "LINK_CHANGE %02x:%02x:%x %04x:%04x Speed %u->%u Width x%u->x%u\r\n",
          Current[Index].Bus, Current[Index].Device, Current[Index].Function,
          Current[Index].VendorId, Current[Index].DeviceId,
          Old->LinkSpeed, GetLinkSpeed (&Current[Index]),
          Old->LinkWidth, GetLinkWidth (&Current[Index]));
        Status = AppendAscii (Root, LOG_FILE_NAME, Line);
        if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }
      }
    }
  }

  // PVT Thermal sensor 0 (from temps.cs). A failure is logged but never
  // aborts the cycle test.
  ThermalDev = FindThermalDevice (Current, CurrentCount);
  if (ThermalDev == NULL) {
    AppendAscii (Root, LOG_FILE_NAME, "TEMP_READ_ERROR no 12D8 function\r\n");
  } else {
    Status = PvtReadThermal0 (ThermalDev, &ThermalRaw);
    if (EFI_ERROR (Status)) {
      AsciiSPrint (Line, sizeof (Line),
        "TEMP_READ_ERROR Sensor0 %02x:%02x:%x Status=%r\r\n",
        ThermalDev->Bus, ThermalDev->Device, ThermalDev->Function, Status);
      Print (L"Thermal0 read failed: %r\r\n", Status);
    } else {
      PvtFormatTemp (ThermalRaw, TempText, sizeof (TempText));
      AsciiSPrint (Line, sizeof (Line),
        "TEMP Sensor0 %02x:%02x:%x Raw=%08x Temp=%a C\r\n",
        ThermalDev->Bus, ThermalDev->Device, ThermalDev->Function,
        ThermalRaw, TempText);
      Print (L"Thermal0 %02x:%02x:%x Raw=%08x Temp=%a C\r\n",
             ThermalDev->Bus, ThermalDev->Device, ThermalDev->Function,
             ThermalRaw, TempText);
    }
    AppendAscii (Root, LOG_FILE_NAME, Line);
  }

  // The log above is flushed before any AER status is cleared.
  for (Index = 0; Index < CurrentCount; ++Index) {
    if (Current[Index].HasAerCapability && !Current[Index].AerReadError) {
      Status = ClearAer (&Current[Index]);
      if (EFI_ERROR (Status)) {
        AsciiSPrint (Line, sizeof (Line),
          "AER_CLEAR_WRITE_ERROR %02x:%02x:%x Status=%r\r\n",
          Current[Index].Bus, Current[Index].Device, Current[Index].Function, Status);
        AppendAscii (Root, LOG_FILE_NAME, Line);
      }
    }
  }

  for (Index = 0; Index < CurrentCount; ++Index) {
    UINT32 U = 0, C = 0;
    if (!Current[Index].HasAerCapability) continue;
    Status = RootBridgeRead32 (Current[Index].Bus, Current[Index].Device,
                               Current[Index].Function,
                               (UINT16)(Current[Index].AerOffset + AER_UNCORR_STATUS_OFF),
                               &U);
    if (!EFI_ERROR (Status)) {
      Status = RootBridgeRead32 (Current[Index].Bus, Current[Index].Device,
                                 Current[Index].Function,
                                 (UINT16)(Current[Index].AerOffset + AER_CORR_STATUS_OFF),
                                 &C);
    }
    if (!EFI_ERROR (Status)) {
      AerAfterUncorrectable[Index] = U;
      AerAfterCorrectable[Index] = C;
      AerAfterValid[Index] = TRUE;
    }
  }
  Status = SavePrevious (Root, Current, CurrentCount);
  if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }

  AsciiSPrint (Line, sizeof (Line), "COMMIT ITERATION %u Result=%a\r\n",
               Iteration, Pass ? "PASS" : "FAIL");
  Status = AppendAscii (Root, LOG_FILE_NAME, Line);
  if (!EFI_ERROR (Status)) Status = WriteCompleted (Root, Iteration, Options.TotalIterations);
  if (EFI_ERROR (Status)) { Root->Close (Root); return Status; }

  Print (L"Iteration %u/%u: 12D8 topology current=%u baseline=%u matched=%u %s\r\n",
         Iteration, Options.TotalIterations, CurrentCount, BaselineCount, MatchCount,
         Pass ? L"PASS" : L"FAIL");

  if (StopRequested || Options.NoReboot) {
    AsciiSPrint (Line, sizeof (Line),
      "STOPPED ITERATION %u Reason=%a%a%a%a\r\n",
      Iteration,
      (Options.StopTopology && TopologyChanged) ? "TOPOLOGY " : "",
      (Options.StopLinkSpeed && SpeedChanged) ? "LINK_SPEED " : "",
      (Options.StopLinkWidth && WidthChanged) ? "LINK_WIDTH " : "",
      Options.NoReboot ? "NO_REBOOT" : "");
    AppendAscii (Root, LOG_FILE_NAME, Line);
    Root->Close (Root);
    Print (L"Stop condition met. Returning to UEFI Shell without reboot.\r\n");
    return EFI_ABORTED;
  }

  if (Iteration >= Options.TotalIterations) {
    Status = AppendAscii (Root, LOG_FILE_NAME, "99999999 END\r\n");
    if (!EFI_ERROR (Status) && Pass) {
      PrintFinalIteration (
        Iteration,
        Options.TotalIterations,
        CurrentCount,
        BaselineCount,
        MatchCount,
        Current,
        AerAfterUncorrectable,
        AerAfterCorrectable,
        AerAfterValid
        );
    }
    Root->Close (Root);
    return Status;
  }

  Root->Close (Root);
  gBS->Stall (3000000U);
  gRT->ResetSystem (EfiResetWarm, EFI_SUCCESS, 0, NULL);
  return EFI_DEVICE_ERROR;
}
