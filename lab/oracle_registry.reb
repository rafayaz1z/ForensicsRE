Description: ForensicsRE lab comparison (AmCache, UserAssist, RecentDocs, RunMRU, TypedPaths)
Author: ForensicsRE lab
Version: 1
Id: 7a1f0a52-5b1e-4f0e-9d6b-2d1c5f3a9e10
Keys:
    -
        Description: AmCache files
        HiveType: Amcache
        Category: Program Execution
        KeyPath: Root\InventoryApplicationFile
        Recursive: true
        Comment: x
    -
        Description: AmCache programs
        HiveType: Amcache
        Category: Program Execution
        KeyPath: Root\InventoryApplication
        Recursive: true
        Comment: x
    -
        Description: UserAssist
        HiveType: NTUSER
        Category: Program Execution
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\*\Count
        Recursive: false
        Comment: x
    -
        Description: RecentDocs
        HiveType: NTUSER
        Category: User Activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs
        Recursive: true
        Comment: x
    -
        Description: RunMRU
        HiveType: NTUSER
        Category: User Activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
        Recursive: false
        Comment: x
    -
        Description: TypedPaths
        HiveType: NTUSER
        Category: User Activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths
        Recursive: false
        Comment: x
