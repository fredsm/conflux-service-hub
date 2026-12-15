package runtime

import (
	"context"
	"time"
)

func recoveryContext()(context.Context,context.CancelFunc){
	return context.WithTimeout(context.Background(),5*time.Second)
}
