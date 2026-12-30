---
name: "Extundelete"
url: "https://extundelete.sourceforge.net/"
tagline: "Ext3 or ext4 partition recovery"
order: 2
added: 2023-01-04
---

Extundelete is a utility that can be used to recover deleted files from an ext3 or ext4 file system. 

It works by searching the file system for blocks of data that used to belong to a file, and then attempting to recreate the file using those blocks of data. It is often used to recover important files that have been accidentally or maliciously deleted. 

**Install:** 

You can download the tool from [here](https://sourceforge.net/project/platformdownload.php?group_id=260221).

**Usage:** 

```bash
# Prints information about the filesystem from the superblock.
--superblock

# Attemps to restore the file which was deleted at the given filename, called as "--restore-file dirname/filename".
--restore-file path/to/deleted/file

# Restores all files possible to undelete to their names before deletion, when possible. Other files are restored to a filename like "file.NNNN".
--restore-all
```

Full usage information can be found [here](https://extundelete.sourceforge.net/options.html).

![image](https://user-images.githubusercontent.com/100603074/210669234-0d2d4920-7856-4731-b81c-3d7132f752ad.png)

*Image used from https://theevilbit.blogspot.com/2013/01/backtrack-forensics-ext34-file-recovery.html*
