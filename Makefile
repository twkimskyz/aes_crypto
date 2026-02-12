
LIBSRC_DIR := libsrc
APP_DIR    := app
LIB_DIR    := lib

.PHONY: all clean lib app

all: lib app

lib:
	@echo ""
	@echo ">>> [lib] Building static library..."
	$(MAKE) -C $(LIBSRC_DIR)

app:
	@echo ""
	@echo ">>> [app] Building application binaries..."
	$(MAKE) -C $(APP_DIR)

clean:
	@echo ""
	@echo ">>> [lib] Cleaning..."
	$(MAKE) -C $(LIBSRC_DIR) clean

	@echo ""
	@echo ">>> [app] Cleaning..."
	$(MAKE) -C $(APP_DIR) clean

	@echo ""
	@echo ">>> [root] Removing libraries from $(LIB_DIR)/"
	rm -f $(LIB_DIR)/*.a
