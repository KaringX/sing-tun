//karing

package wintun

import (
	"syscall"

	"golang.org/x/sys/windows"
)

type loggerLevel int //karing

const ( //karing
	logInfo loggerLevel = iota
	logWarn
	logErr
)

var winTunLogErr string                           //karing
var winTunLogFunc func(level int, message string) //karing
func init() { //karing
	syscall.Syscall(procWintunSetLogger.Addr(), 1, windows.NewCallback(func(level loggerLevel, timestamp uint64, msg *uint16) int {
		if level >= logErr || winTunLogFunc != nil {
			message := "wintun: " + windows.UTF16PtrToString(msg)
			if level >= logErr {
				winTunLogErr = message
			}

			if winTunLogFunc != nil {
				winTunLogFunc(int(level), message)
			}
		}

		return 0
	}), 0, 0)
}

func SetLogFunc(log func(level int, message string)) { //karing
	winTunLogFunc = log
}
