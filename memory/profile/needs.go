package profile

// Kernel is one kernel build a profile exists for: the build number and the
// PDB of its multiprocessor kernel (ntkrnlmp.pdb, which every x64 build
// since Windows Vista links ntoskrnl.exe against).
type Kernel struct {
	Build uint32
	PDB   PDB
}

// Kernels are the builds the generator can claim. 26100 is Windows 11 24H2
// and Server 2025; 14393 is Windows 10 1607 and Server 2016, a deliberately
// older era (before the segment heap reached the kernel pool) to measure
// what a second build costs.
var Kernels = []Kernel{
	{Build: 14393, PDB: PDB{Name: "ntkrnlmp.pdb", GUID: "3DFC5F7228304C26859E55E481700385", Age: 1}},
	{Build: 26100, PDB: PDB{Name: "ntkrnlmp.pdb", GUID: "953A8DE880B0818C32DA2DEC1D79C2D9", Age: 1}},
}

// Need is a structure the generator lays out: its size, the members it
// writes or computes from (each a dotted path through embedded structures),
// and those a build may lack.
type Need struct {
	Type string
	// Optional says a build's PDB may not type the structure at all.
	Optional        bool
	Members         []string
	OptionalMembers []string
}

// Needs are the structures the generator uses. A profile holds exactly
// these: tools/memprofile resolves each against a build's PDB, and fails on
// a required one the PDB does not answer.
var Needs = []Need{
	{Type: "_EPROCESS",
		Members: []string{
			"Pcb.Header.Type", "Pcb.Header.WaitListHead", "Pcb.DirectoryTableBase",
			"Pcb.ThreadListHead", "Pcb.ProcessListEntry",
			"ThreadListHead", "ActiveProcessLinks", "UniqueProcessId", "InheritedFromUniqueProcessId",
			"ImageFileName", "CreateTime", "ExitTime", "ExitStatus", "ActiveThreads",
			"Session", "SessionProcessLinks", "Token.Value", "SeAuditProcessCreationInfo.ImageFileName",
			"Peb", "SectionBaseAddress", "SectionObject", "ObjectTable", "VadRoot.Root", "VadCount",
		},
		OptionalMembers: []string{
			// A flag bit in 26100; 14393 keeps it in Flags.
			"ProcessInSession",
			// The image's file object, since Windows 10 1709.
			"ImageFilePointer",
		}},
	{Type: "_ETHREAD",
		Members: []string{
			"Tcb.Header.Type", "Tcb.Header.WaitListHead", "Tcb.Process", "Tcb.ApcState.Process",
			"Tcb.State", "Tcb.StackLimit", "Tcb.StackBase", "Tcb.InitialStack", "Tcb.KernelStack",
			"Tcb.Teb", "Tcb.ThreadListEntry", "Tcb.WaitReason",
			"Cid.UniqueProcess", "Cid.UniqueThread", "CreateTime", "ExitTime",
			"StartAddress", "Win32StartAddress", "ThreadListEntry",
		}},
	{Type: "_KTHREAD", Members: []string{"Teb", "KernelStack", "InitialStack", "ApcState.Process", "State"}},
	{Type: "_KPCR", Members: []string{"Prcb", "Self", "CurrentPrcb", "KdVersionBlock", "MajorVersion", "MinorVersion"}},
	{Type: "_KPRCB", Members: []string{"CurrentThread", "Number"}},
	{Type: "_KUSER_SHARED_DATA",
		Members: []string{
			"TickCountMultiplier", "InterruptTime.LowPart", "InterruptTime.High1Time", "InterruptTime.High2Time",
			"SystemTime.LowPart", "SystemTime.High1Time", "SystemTime.High2Time",
			"ImageNumberLow", "ImageNumberHigh", "NtSystemRoot", "NtProductType", "ProductTypeIsValid",
			"NativeProcessorArchitecture", "NtMajorVersion", "NtMinorVersion",
			"ActiveProcessorCount", "ActiveGroupCount", "NumberOfPhysicalPages", "TickCountQuad",
		},
		OptionalMembers: []string{"NtBuildNumber"}},
	{Type: "_DBGKD_GET_VERSION64", Members: []string{
		"MajorVersion", "MinorVersion", "ProtocolVersion", "KdSecondaryVersion", "Flags", "MachineType",
		"MaxPacketType", "MaxStateChange", "MaxManipulate", "KernBase", "PsLoadedModuleList", "DebuggerDataList",
	}},
	{Type: "_KLDR_DATA_TABLE_ENTRY", Members: []string{
		"InLoadOrderLinks", "DllBase", "EntryPoint", "SizeOfImage", "FullDllName", "BaseDllName",
		"TimeDateStamp", "LoadCount",
	}},
	{Type: "_POOL_HEADER", Members: []string{"PreviousSize", "PoolIndex", "BlockSize", "PoolType", "PoolTag"}},
	{Type: "_OBJECT_HEADER", Members: []string{"PointerCount", "HandleCount", "TypeIndex", "InfoMask", "Body"}},
	{Type: "_OBJECT_HEADER_CREATOR_INFO"},
	{Type: "_OBJECT_HEADER_NAME_INFO", Members: []string{"Directory", "Name"}},
	{Type: "_OBJECT_HEADER_HANDLE_INFO"},
	{Type: "_OBJECT_HEADER_QUOTA_INFO"},
	{Type: "_OBJECT_HEADER_PROCESS_INFO"},
	{Type: "_OBJECT_HEADER_AUDIT_INFO"},
	{Type: "_OBJECT_HEADER_EXTENDED_INFO", Optional: true},
	{Type: "_OBJECT_HEADER_PADDING_INFO", Optional: true},
	{Type: "_OBJECT_TYPE", Members: []string{
		"TypeList", "Name", "Index", "TotalNumberOfObjects", "TotalNumberOfHandles", "Key",
	}},
	{Type: "_HANDLE_TABLE", Members: []string{"TableCode", "QuotaProcess", "UniqueProcessId", "HandleTableList", "NextHandleNeedingPool"}},
	{Type: "_HANDLE_TABLE_ENTRY", Members: []string{"ObjectPointerBits", "Attributes", "GrantedAccessBits", "Unlocked", "RefCnt"}},
	{Type: "_UNICODE_STRING", Members: []string{"Length", "MaximumLength", "Buffer"}},
	{Type: "_PEB", Members: []string{
		"ImageBaseAddress", "Ldr", "ProcessParameters", "ProcessHeap",
		"OSMajorVersion", "OSMinorVersion", "OSBuildNumber", "OSPlatformId",
		"ImageSubsystem", "ImageSubsystemMajorVersion", "NumberOfProcessors", "SessionId",
	}},
	{Type: "_TEB", Members: []string{
		"NtTib.Self", "NtTib.StackBase", "NtTib.StackLimit",
		"ClientId.UniqueProcess", "ClientId.UniqueThread", "ProcessEnvironmentBlock",
	}},
	{Type: "_RTL_USER_PROCESS_PARAMETERS", Members: []string{
		"MaximumLength", "Length", "Flags", "CurrentDirectory.DosPath", "CurrentDirectory.Handle",
		"DllPath", "ImagePathName", "CommandLine", "WindowTitle", "Environment", "EnvironmentSize",
	}},
	{Type: "_PEB_LDR_DATA", Members: []string{
		"Length", "Initialized", "InLoadOrderModuleList", "InMemoryOrderModuleList", "InInitializationOrderModuleList",
	}},
	{Type: "_LDR_DATA_TABLE_ENTRY", Members: []string{
		"InLoadOrderLinks", "InMemoryOrderLinks", "InInitializationOrderLinks",
		"DllBase", "EntryPoint", "SizeOfImage", "FullDllName", "BaseDllName",
		"ObsoleteLoadCount", "TimeDateStamp", "LoadTime",
	}},
	{Type: "_TOKEN", Members: []string{"TokenType", "SessionId", "UserAndGroupCount", "UserAndGroups"}},
	{Type: "_SID_AND_ATTRIBUTES", Members: []string{"Sid", "Attributes"}},
	// The session space: 26100's PDB does not type it.
	{Type: "_MM_SESSION_SPACE", Optional: true, Members: []string{"SessionId", "ProcessList"}},
	{Type: "_MMVAD_SHORT", Members: []string{
		"VadNode", "StartingVpn", "EndingVpn", "StartingVpnHigh", "EndingVpnHigh",
		"u.VadFlags.VadType", "u.VadFlags.Protection", "u.VadFlags.PrivateMemory",
	}},
	{Type: "_MMVAD", Members: []string{"Core", "Subsection", "FirstPrototypePte", "LastContiguousPte", "ViewLinks", "VadsProcess"},
		OptionalMembers: []string{"FileObject"}},
	{Type: "_RTL_BALANCED_NODE", Members: []string{"Left", "Right", "ParentValue"}},
	{Type: "_SUBSECTION", Members: []string{"ControlArea", "SubsectionBase", "NextSubsection", "PtesInSubsection"}},
	{Type: "_CONTROL_AREA", Members: []string{
		"Segment", "ListHead", "NumberOfSectionReferences", "NumberOfPfnReferences", "NumberOfMappedViews",
		"NumberOfUserReferences", "u.Flags.File", "u.Flags.Image", "FilePointer.Value",
	}},
	{Type: "_SEGMENT", Members: []string{"ControlArea", "TotalNumberOfPtes", "SizeOfSegment"}},
	{Type: "_FILE_OBJECT", Members: []string{"Type", "Size", "DeviceObject", "FileName", "SectionObjectPointer", "Flags"}},
	{Type: "_SECTION_OBJECT_POINTERS", Members: []string{"DataSectionObject", "SharedCacheMap", "ImageSectionObject"}},
}

// UnionMembers names the type of a member of an unnamed union, for the
// member paths that pass through one. libvapour's table keeps the union as
// a member ("u") but drops its type, which the PDB names only
// "<unnamed-tag>"; a union's members all start at the union's own offset,
// so the path continues in the named member's type, as the PDB records it.
var UnionMembers = map[string]string{
	"_MMVAD_SHORT.u.VadFlags": "_MMVAD_FLAGS",
	"_CONTROL_AREA.u.Flags":   "_MMSECTION_FLAGS",
}

// NeedSymbols are the globals and functions the generator fills or points
// at; every build's PDB names them.
var NeedSymbols = []string{
	"CmNtCSDVersion",
	"KdDebuggerDataBlock",
	"KdVersionBlock",
	"KdpDataBlockEncoded",
	"KdpDebuggerDataListHead",
	"KeBootTime",
	"KeBugCheckEx",
	"KeNumberProcessors",
	"KiProcessListHead",
	"KiProcessorBlock",
	"KiSystemStartup",
	"MmHighestUserAddress",
	"MmPfnDatabase",
	"MmProtectToValue",
	"MmSystemRangeStart",
	"MmUserProbeAddress",
	"NtBuildLab",
	"NtBuildNumber",
	"ObHeaderCookie",
	"ObTypeIndexTable",
	"ObpInfoMaskToOffset",
	"ObpRootDirectoryObject",
	"ObpTypeObjectType",
	"PsActiveProcessHead",
	"PsInitialSystemProcess",
	"PsLoadedModuleList",
	"PsProcessType",
	"PsThreadType",
	"PspCidTable",
}

// OptionalSymbols are globals some builds' PDBs lack.
var OptionalSymbols = []string{"IoFileObjectType"}
