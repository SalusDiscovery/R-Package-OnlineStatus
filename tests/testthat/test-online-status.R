test_that("init, queueing, capping, and flush work without network", {
	sent_calls <- list()
	mock_sender <- function(url, method, json_body, auth_token) {
		sent_calls[[length(sent_calls) + 1L]] <<- list(
			url = url,
			method = method,
			body = jsonlite::fromJSON(json_body, simplifyVector = FALSE)
		)
		list(status_code = 200L, ok = TRUE)
	}

	init_online_status(
		endpoint_url = "https://example-db.firebaseio.com",
		auth_token = "secret123",
		app_name = "Instrument Dashboard",
		instrument_id = "POP Proto 01",
		display_name = "Prototype 1",
		color = "#10B981",
		flush_interval_sec = 60,
		max_queue = 5L,
		use_async = FALSE,
		http_sender = mock_sender
	)

	set_payload_field("custom_sensors", list(temp_c = 37.2))

	set_app_context(
		ui_mode = "Operator",
		program = "Program_Simulate.R",
		versions = list("POP-Interface" = "v1.4.2")
	)

	for (i in 1:7) {
		set_status("Imaging", state = "RUNNING", details = list("Current Frame" = i, "Total Frames" = 40))
	}

	st <- get_online_status_state()
	expect_equal(st$instrument_id, "pop-proto-01")
	expect_equal(st$queue_length, 5L) # capped at max_queue = 5

	ok <- flush_status(force = TRUE)
	expect_true(ok)
	expect_equal(length(sent_calls), 1L)
	expect_true(grepl("/instrument-dashboard/pop-proto-01\\.json\\?auth=secret123$", sent_calls[[1]]$url))
	expect_equal(sent_calls[[1]]$body$custom_sensors$temp_c, 37.2)
	expect_equal(sent_calls[[1]]$body$instrument$color, "#10B981")
	expect_equal(sent_calls[[1]]$body$status$name, "Imaging")
	expect_equal(sent_calls[[1]]$body$status$details[["Current Frame"]], 7)
	expect_equal(length(sent_calls[[1]]$body$event_queue), 5L)
	expect_equal(get_online_status_state()$queue_length, 0L)

	# Urgent status flushes immediately
	set_status("Run Complete", state = "RUN_COMPLETE", details = list("Assay" = "HPV"), urgent = TRUE)
	expect_equal(length(sent_calls), 2L)
	expect_equal(sent_calls[[2]]$body$status$state, "RUN_COMPLETE")
})

test_that("service account JWT signing and access_token URL work offline", {
	key <- openssl::rsa_keygen(2048)
	sa_tmp <- tempfile(fileext = ".json")
	on.exit(unlink(sa_tmp), add = TRUE)
	jsonlite::write_json(list(
		client_email = "test@pop-database-80328.iam.gserviceaccount.com",
		private_key = openssl::write_pem(key),
		token_uri = "https://oauth2.googleapis.com/token"
	), sa_tmp, auto_unbox = TRUE)

	OnlineStatus:::.reset_online_status_env()
	tok <- OnlineStatus:::.get_service_account_token(sa_tmp, token_fetcher = function(uri, jwt) {
		expect_equal(length(strsplit(jwt, ".", fixed = TRUE)[[1]]), 3L)
		list(access_token = "ya29.mock-token", expires_in = 3600)
	})
	expect_equal(tok, "ya29.mock-token")

	url <- OnlineStatus:::.build_target_url(
		"https://pop-database-80328-default-rtdb.firebaseio.com",
		"instrument_dashboard",
		"pop-proto-01",
		access_token = tok
	)
	expect_equal(url, "https://pop-database-80328-default-rtdb.firebaseio.com/instrument_dashboard/pop-proto-01.json?access_token=ya29.mock-token")
})
