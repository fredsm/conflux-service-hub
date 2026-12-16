package updater
import "testing"
func TestUpgradeOrder(t *testing.T){
 for _,v:=range []string{"v1.2.0","v1.10.0","v2.0.0"}{if e:=checkUpgrade("v1.1.0",v);e!=nil{t.Fatal(e)}}
 for _,v:=range []string{"v1.1.0","v1.0.9","v0.9.0","v2.0.0-rc"}{if checkUpgrade("v1.1.0",v)==nil{t.Fatal("accepted "+v)}}
}
func TestHealthAddress(t *testing.T){if _,e:=NewSystemd("127.0.0.1:8443");e!=nil{t.Fatal(e)};if _,e:=NewSystemd("0.0.0.0:8443");e==nil{t.Fatal("accepted nonloopback")}}
