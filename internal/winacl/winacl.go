// Package winacl says whether a file on Windows can be changed only by the
// administrators: it reads the file's owner and access list, and those of
// its folders up to one the caller names. The caller takes that folder
// from Windows, never from the environment. Its code builds on Windows
// only.
package winacl
